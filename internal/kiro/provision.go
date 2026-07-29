// Package kiro 是 Kiro 侧的客户端：开号所需的组织 / Identity Center /
// 订阅编排，以及 Key 存活检测和额度查询。只与远端打交道，不碰数据库。
package kiro

import (
	"encoding/json"
	"fmt"
	"kiro-manager/internal/awsx"
	"kiro-manager/internal/config"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/logsafe"
	"kiro-manager/internal/sso"
	"math/rand"
	"strings"
	"sync"
	"time"
)

var subTypes = map[string]string{
	"20":  "Q_DEVELOPER_STANDALONE_PRO",
	"40":  "Q_DEVELOPER_STANDALONE_PRO_PLUS",
	"100": "Q_DEVELOPER_STANDALONE_PRO_MAX",
	"200": "Q_DEVELOPER_STANDALONE_POWER",
}

type AccountResult struct {
	Username      string
	Password      string
	StartURL      string
	UserID        string
	SubStatus     string
	Region        string
	APIKey        string
	SessionCookie string
}

var (
	firstNames   = []string{"James", "John", "Robert", "Michael", "David", "William", "Richard", "Joseph", "Thomas", "Charles", "Mary", "Patricia", "Jennifer", "Linda", "Elizabeth"}
	lastNames    = []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez"}
	emailDomains = []string{"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}
	jobTitles    = []string{"Software Engineer", "DevOps Engineer", "Data Scientist", "Cloud Architect"}
	cities       = []string{"New York", "Los Angeles", "Chicago", "Houston", "Phoenix"}
	statesList   = []string{"NY", "CA", "IL", "TX", "AZ"}
)

func pick(a []string) string { return a[rand.Intn(len(a))] }

type Provisioner struct {
	Base          *awsx.Client
	Sess          *awsx.Client
	Log           func(string)
	YesCaptchaKey string
	Proxy         *config.Proxy
	Models        []interface{}
	APIKeyWorkers int
}

func NewProvisioner(ak, sk, region string, proxy *config.Proxy, logger func(string)) (*Provisioner, error) {
	var base *awsx.Client
	if proxy != nil && proxy.IsSet() {
		base = awsx.NewWithProxy(ak, sk, region, proxy)
		logger(fmt.Sprintf("使用代理: %s:%s", proxy.Host, proxy.Port))
	} else {
		base = awsx.New(ak, sk, region)
	}

	arn, account, err := base.GetCallerIdentity()
	if err != nil {
		return nil, fmt.Errorf("身份验证失败: %v", err)
	}
	logger(fmt.Sprintf("当前身份: %s (账号 %s)", arn, account))

	sess, err := base.GetSessionToken()
	if err != nil {
		return nil, fmt.Errorf("获取 STS 临时凭证失败: %v", err)
	}
	if proxy != nil && proxy.IsSet() {
		sess.HTTP = base.HTTP
	}
	logger("已获取 STS 临时凭证")

	return &Provisioner{Base: base, Sess: sess, Log: logger, Proxy: proxy}, nil
}

// ── Step 1: Organization ─────────────────────────────────────────

func (p *Provisioner) EnsureOrganization() {
	r, code, _ := p.Base.Org("AWSOrganizationsV20161128.DescribeOrganization", awsx.M{})
	if code == 200 && r != nil {
		if org := awsx.Map(r, "Organization"); org != nil {
			p.Log(fmt.Sprintf("Organization 已存在: %s", awsx.Str(org, "Id")))
			return
		}
	}
	r, code, _ = p.Base.Org("AWSOrganizationsV20161128.CreateOrganization", awsx.M{"FeatureSet": "ALL"})
	if code == 200 && r != nil {
		if org := awsx.Map(r, "Organization"); org != nil {
			p.Log(fmt.Sprintf("已创建 Organization: %s", awsx.Str(org, "Id")))
			return
		}
	}
	p.Log("创建 Organization 失败/跳过，继续执行")
}

// ── Step 2: Identity Center ──────────────────────────────────────

func (p *Provisioner) ConfigureSSO(instanceArn string) {
	_, code, _ := p.Base.SWB("SWBService.UpdateSsoConfiguration", awsx.M{
		"instanceArn":       instanceArn,
		"configurationType": "APP_AUTHENTICATION_CONFIGURATION",
		"ssoConfiguration": awsx.M{
			"mfaMode":             "DISABLED",
			"noMfaSignInBehavior": "ALLOWED_WITH_ENROLLMENT",
			"allowedMfaTypes":     []string{"TOTP", "WEBAUTHN"},
		},
	})
	if code == 200 {
		p.Log("已关闭 Identity Center MFA")
	} else {
		p.Log("调整 MFA 配置失败，继续执行")
	}
}

// FindIdentityCenter 只读地找已启用的 Identity Center 实例。和
// EnsureIdentityCenter 的区别是：查不到就直接报错，绝不顺手去创建 / 关联目录。
// 事后单独补一刀配置（比如只开超刷）用它，免得误触发一整套开通流程。
func (p *Provisioner) FindIdentityCenter() (instanceArn, storeID string, err error) {
	r, code, e := p.Base.SSOAdmin("SWBExternalService.ListInstances", awsx.M{})
	if e != nil {
		return "", "", fmt.Errorf("网络错误: %v", e)
	}
	if code != 200 {
		return "", "", fmt.Errorf("ListInstances 失败 [%d]", code)
	}
	insts := awsx.Arr(r, "Instances")
	if len(insts) == 0 {
		return "", "", fmt.Errorf("该母号还没有启用 Identity Center")
	}
	inst, ok := insts[0].(map[string]interface{})
	if !ok {
		return "", "", fmt.Errorf("ListInstances 返回格式错误")
	}
	instanceArn = awsx.Str(inst, "InstanceArn")
	storeID = awsx.Str(inst, "IdentityStoreId")
	if instanceArn == "" {
		return "", "", fmt.Errorf("Identity Center 实例缺少 InstanceArn")
	}
	return instanceArn, storeID, nil
}

// SetOverageForAccount 给这个母号现有的 Kiro profile 单独开 / 关超刷。
// UpdateProfile 要的 instanceArn、profileArn、profileName 全部现查——库里没存
// 过这些，也不需要存：它们都能从 AK/SK 直接问出来。profileName 用远端读到的
// 原值，避免这一刀顺手把 profile 改名。
// 返回被改动的 profileArn，供调用方记日志。
func (p *Provisioner) SetOverageForAccount(enabled bool) (string, error) {
	instanceArn, _, err := p.FindIdentityCenter()
	if err != nil {
		return "", err
	}
	profile := p.FindProfile("")
	if profile == nil {
		return "", fmt.Errorf("该母号还没有 Kiro profile，请先开一次号")
	}
	profileArn := awsx.Str(profile, "arn")
	if profileArn == "" {
		return "", fmt.Errorf("Kiro profile 缺少 arn")
	}
	profileName := awsx.Str(profile, "profileName")
	if profileName == "" {
		profileName = fmt.Sprintf("KiroProfile-%s", p.Base.Region)
	}
	profileRegion := p.Base.Region
	if parts := strings.Split(profileArn, ":"); len(parts) > 3 && parts[3] != "" {
		profileRegion = parts[3]
	}

	status := "DISABLED"
	if enabled {
		status = "ENABLED"
	}
	if err := p.updateProfileOptIns(profileArn, profileName, instanceArn, profileRegion, status); err != nil {
		return profileArn, err
	}
	return profileArn, nil
}

func (p *Provisioner) EnsureIdentityCenter() (instanceArn, storeID, startURL string, err error) {
	r, code, _ := p.Base.SSOAdmin("SWBExternalService.ListInstances", awsx.M{})
	if code == 200 && r != nil {
		if insts := awsx.Arr(r, "Instances"); len(insts) > 0 {
			inst := insts[0].(map[string]interface{})
			storeID = awsx.Str(inst, "IdentityStoreId")
			instanceArn = awsx.Str(inst, "InstanceArn")
			if storeID != "" {
				startURL = fmt.Sprintf("https://%s.awsapps.com/start", storeID)
				p.Log(fmt.Sprintf("Identity Center 已启用: %s | store=%s", instanceArn, storeID))
				p.ConfigureSSO(instanceArn)
				return
			}
			p.Log(fmt.Sprintf("Identity Center 实例存在但未关联目录: %s，正在补关联...", instanceArn))
		}
	}

	if instanceArn == "" {
		p.Log("未检测到 Identity Center，正在自动启用...")
		p.Base.SWB("SWBService.RegisterRegion", awsx.M{})

		for i := 0; i < 10; i++ {
			r, code, _ = p.Base.SWB("SWBService.StartPeregrine", awsx.M{"permissionSetsEnabled": true})
			if code == 200 && r != nil {
				if arn := awsx.Str(r, "instanceArn"); arn != "" {
					instanceArn = arn
					break
				}
			}
			time.Sleep(3 * time.Second)
		}
		if instanceArn == "" {
			err = fmt.Errorf("StartPeregrine 多次限流/失败")
			return
		}

		for i := 0; i < 30; i++ {
			r, code, _ = p.Base.SWB("SWBService.GetPeregrineStatus", awsx.M{})
			if code == 200 && r != nil && awsx.Str(r, "ssoStatus") == "ENABLED" {
				break
			}
			time.Sleep(2 * time.Second)
		}
	}

	r, code, _ = p.Base.SWB("SWBService.AssociateDirectory", awsx.M{
		"directoryType": "UserPool",
		"instanceArn":   instanceArn,
	})
	if code != 200 {
		err = fmt.Errorf("AssociateDirectory 失败 [%d]", code)
		return
	}

	dirAssoc := awsx.Map(r, "directoryAssociation")
	if dirAssoc == nil {
		err = fmt.Errorf("AssociateDirectory 返回格式错误")
		return
	}
	dirID := awsx.Str(dirAssoc, "directoryId")

	p.Base.SWB("SWBService.PutMfaDeviceManagementForDirectory", awsx.M{
		"directoryId":    dirID,
		"directoryType":  "UserPool",
		"userPermission": "ALL_ACTIONS",
		"instanceArn":    instanceArn,
	})
	p.ConfigureSSO(instanceArn)

	storeID = dirID
	startURL = fmt.Sprintf("https://%s.awsapps.com/start", dirID)
	p.Log(fmt.Sprintf("Identity Center 已启用: %s | store=%s", instanceArn, storeID))
	return
}

// ── Step 3: Kiro Profile ─────────────────────────────────────────

func (p *Provisioner) FindProfile(arn string) map[string]interface{} {
	r, code, _ := p.Base.CW("AWSCodeWhispererService.ListProfiles", awsx.M{"optInFeaturesType": "KIRO"})
	if code != 200 || r == nil {
		return nil
	}
	profiles := awsx.Arr(r, "profiles")
	if len(profiles) == 0 {
		return nil
	}
	if arn != "" {
		for _, pr := range profiles {
			profile := pr.(map[string]interface{})
			if awsx.Str(profile, "arn") == arn {
				return profile
			}
		}
		return nil
	}
	return profiles[0].(map[string]interface{})
}

func profileAppArn(profile map[string]interface{}) string {
	id := awsx.Map(profile, "identityDetails")
	if id == nil {
		return ""
	}
	sso := awsx.Map(id, "ssoIdentityDetails")
	if sso == nil {
		return ""
	}
	return awsx.Str(sso, "oidcClientId")
}

func (p *Provisioner) WaitProfileReady(profileArn string) (string, error) {
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		profile := p.FindProfile(profileArn)
		if profile != nil {
			appArn := profileAppArn(profile)
			if appArn != "" {
				p.Log(fmt.Sprintf("Kiro profile SSO application 已关联: %s", appArn))
				return appArn, nil
			}
			p.Log(fmt.Sprintf("等待 Kiro profile 关联... status=%s", awsx.Str(profile, "status")))
		}
		time.Sleep(5 * time.Second)
	}
	return "", fmt.Errorf("Kiro profile 等待 SSO application 超时")
}

func (p *Provisioner) DeleteProfile(profileArn string) error {
	_, code, e := p.Base.CW("AWSCodeWhispererService.DeleteProfile", awsx.M{"profileArn": profileArn})
	if e != nil {
		return fmt.Errorf("网络错误: %v", e)
	}
	if code != 200 {
		return fmt.Errorf("DeleteProfile 失败 [%d]", code)
	}
	return nil
}

func (p *Provisioner) EnsureProfile(instanceArn string) (profileArn, appArn string, err error) {
	recreate := false
	existing := p.FindProfile("")
	if existing != nil {
		status := awsx.Str(existing, "status")
		profileArn = awsx.Str(existing, "arn")

		if status == "CREATE_FAILED" {
			recreate = true
			p.Log(fmt.Sprintf("发现失败的 Kiro profile: %s (status=%s)，尝试删除后重建...", profileArn, status))
			if delErr := p.DeleteProfile(profileArn); delErr != nil {
				p.Log(fmt.Sprintf("  删除失败 profile 失败: %v，尝试直接新建", delErr))
			} else {
				p.Log("  已删除失败的 profile")
				time.Sleep(3 * time.Second)
			}
			profileArn = ""
		} else {
			p.Log(fmt.Sprintf("复用已有 Kiro profile: %s | status=%s", profileArn, status))
			appArn, err = p.WaitProfileReady(profileArn)
			return
		}
	}

	r, code, e := p.Base.CW("AWSCodeWhispererService.CreateProfile", awsx.M{
		"profileName":                   fmt.Sprintf("KiroProfile-%s", p.Base.Region),
		"referenceTrackerConfiguration": awsx.M{"recommendationsWithReferences": "ALLOW"},
		"activeFunctionalities":         []string{"ANALYSIS", "CONVERSATIONS", "TASK_ASSIST", "TRANSFORMATIONS", "COMPLETIONS"},
		"resourcePolicy":                awsx.M{"effect": "ALLOW"},
		"optInFeatures":                 awsx.M{"dashboardAnalytics": awsx.M{"toggle": "ON"}},
		"identitySource":                awsx.M{"ssoIdentitySource": awsx.M{"instanceArn": instanceArn, "ssoRegion": p.Base.Region}},
		"clientToken":                   idgen.UUID(),
	})
	if e != nil || code != 200 {
		detail := logsafe.RemoteSummary(r)
		if recreate {
			err = fmt.Errorf("profile 重建仍失败，母号不可用: [%d] %s", code, detail)
		} else {
			err = fmt.Errorf("CreateProfile 失败 [%d]: %s", code, detail)
		}
		return
	}
	profileArn = awsx.Str(r, "profileArn")
	p.Log(fmt.Sprintf("已创建 Kiro profile: %s", profileArn))
	appArn, err = p.WaitProfileReady(profileArn)
	return
}

// ── Step 3.5: 开启 API Key + 获取模型列表 ────────────────────────

func (p *Provisioner) EnableAPIKeys(profileArn, profileName, instanceArn, profileRegion string) error {
	return p.updateProfileOptIns(profileArn, profileName, instanceArn, profileRegion, "DISABLED")
}

// EnableOverage 开启「超刷」(overage)：允许配额用尽后继续按量使用。
// 单独一步发送，避免和开 API Key 同一次请求相互影响。
func (p *Provisioner) EnableOverage(profileArn, profileName, instanceArn, profileRegion string) error {
	return p.updateProfileOptIns(profileArn, profileName, instanceArn, profileRegion, "ENABLED")
}

func (p *Provisioner) updateProfileOptIns(profileArn, profileName, instanceArn, profileRegion, overageStatus string) error {
	client := p.Sess
	if profileRegion != "" && profileRegion != p.Sess.Region {
		client = p.Sess.WithRegion(profileRegion)
	}

	r, code, err := client.KiroMgmt("KiroControlPlaneService.UpdateProfile", awsx.M{
		"profileArn":  profileArn,
		"profileName": profileName,
		"identitySource": awsx.M{
			"ssoIdentitySource": awsx.M{"instanceArn": instanceArn, "ssoRegion": p.Base.Region},
		},
		"optInFeatures": awsx.M{
			"dashboardAnalytics":   awsx.M{"toggle": "ON"},
			"overageConfiguration": awsx.M{"overageStatus": overageStatus},
			"autonomousAgents":     awsx.M{"toggle": "ON"},
			"apiKeys":              awsx.M{"toggle": "ON"},
		},
		"optInFeaturesType":             "KIRO",
		"referenceTrackerConfiguration": awsx.M{"recommendationsWithReferences": "ALLOW"},
		"activeFunctionalities":         []string{"ANALYSIS", "CONVERSATIONS", "TASK_ASSIST", "TRANSFORMATIONS", "COMPLETIONS"},
		"resourcePolicy":                awsx.M{"effect": "ALLOW"},
	})
	if err != nil {
		return fmt.Errorf("网络错误: %v", err)
	}
	if code != 200 {
		msg := ""
		if r != nil {
			msg = awsx.Str(r, "message") + awsx.Str(r, "Message")
		}
		return fmt.Errorf("[%d] %s", code, msg)
	}
	return nil
}

func (p *Provisioner) GetKiroModels(profileRegion string) ([]interface{}, error) {
	client := p.Sess
	if profileRegion != "" && profileRegion != p.Sess.Region {
		client = p.Sess.WithRegion(profileRegion)
	}

	r, code, err := client.KiroMgmt("KiroControlPlaneService.ListProfiles", awsx.M{
		"optInFeaturesType": "KIRO",
	})
	if err != nil {
		return nil, fmt.Errorf("网络错误: %v", err)
	}
	if code != 200 {
		return nil, fmt.Errorf("[%d]", code)
	}
	return awsx.Arr(r, "availableModels"), nil
}

// ── Step 4: 创建用户 ─────────────────────────────────────────────

func (p *Provisioner) CreateUser(storeID, username string) (userID, password string, err error) {
	fn, ln := pick(firstNames), pick(lastNames)
	email := fmt.Sprintf("%s@%s", username, pick(emailDomains))
	phone := fmt.Sprintf("+1%d%d%d", 200+rand.Intn(800), 100+rand.Intn(900), 1000+rand.Intn(9000))
	street := fmt.Sprintf("%d %s", 100+rand.Intn(9900), pick([]string{"Main St", "Oak Ave", "Park Blvd"}))

	body := awsx.M{
		"IdentityStoreId": storeID,
		"UserName":        username,
		"UserAttributes": awsx.M{
			"emails": awsx.M{"ComplexListValue": []awsx.M{
				{"value": awsx.M{"StringValue": email}, "type": awsx.M{"StringValue": "work"}, "primary": awsx.M{"BooleanValue": true}},
			}},
			"name": awsx.M{"ComplexValue": awsx.M{
				"givenName": awsx.M{"StringValue": fn}, "familyName": awsx.M{"StringValue": ln},
			}},
			"displayName": awsx.M{"StringValue": fn + " " + ln},
			"phoneNumbers": awsx.M{"ComplexListValue": []awsx.M{
				{"value": awsx.M{"StringValue": phone}, "type": awsx.M{"StringValue": "work"}, "primary": awsx.M{"BooleanValue": true}},
			}},
			"addresses": awsx.M{"ComplexListValue": []awsx.M{{
				"streetAddress": awsx.M{"StringValue": street},
				"locality":      awsx.M{"StringValue": pick(cities)},
				"region":        awsx.M{"StringValue": pick(statesList)},
				"postalCode":    awsx.M{"StringValue": fmt.Sprintf("%d", 10000+rand.Intn(90000))},
				"country":       awsx.M{"StringValue": "US"},
				"type":          awsx.M{"StringValue": "work"},
				"primary":       awsx.M{"BooleanValue": true},
			}}},
			"title": awsx.M{"StringValue": pick(jobTitles)},
		},
		"Active":       true,
		"PasswordMode": "OTP",
	}

	r, code, e := p.Sess.IDStore("AWSIdentityStoreService.CreateUser", body)
	if e != nil {
		err = fmt.Errorf("网络错误: %v", e)
		return
	}
	if code != 200 {
		msg := ""
		if r != nil {
			msg = awsx.Str(r, "message")
			if msg == "" {
				msg = awsx.Str(r, "Message")
			}
		}
		err = fmt.Errorf("[%d] %s", code, msg)
		return
	}

	password = awsx.Str(r, "Password")
	if user := awsx.Map(r, "User"); user != nil {
		userID = awsx.Str(user, "UserId")
	}
	return
}

// ── Step 4.5: Group 订阅 ─────────────────────────────────────────

func (p *Provisioner) EnsureGroup(storeID string) (groupID string, err error) {
	// 名字必须带随机量：分钟级时间戳没有唯一性，同一分钟内跑两次开号会撞出
	// ConflictException，而失败的 Group 不会被清理，留在那儿等着下次撞。
	groupName := fmt.Sprintf("KiroPower-%s-%s", time.Now().Format("0102-1504"), idgen.Alnum(6))

	p.Log(fmt.Sprintf("  创建 Group: %s...", groupName))
	r, code, e := p.Sess.IDStore("AWSIdentityStoreService.CreateGroup", awsx.M{
		"IdentityStoreId": storeID,
		"DisplayName":     groupName,
	})
	if e != nil || code != 200 {
		msg := ""
		if r != nil {
			msg = awsx.Str(r, "message") + awsx.Str(r, "Message") + awsx.Str(r, "__type")
		}
		err = fmt.Errorf("创建 Group 失败 [%d]: %s", code, msg)
		return
	}
	if g := awsx.Map(r, "Group"); g != nil {
		groupID = awsx.Str(g, "GroupId")
	}
	if groupID == "" {
		groupID = awsx.Str(r, "GroupId")
	}
	if groupID == "" {
		err = fmt.Errorf("创建 Group 返回无 GroupId: %s", logsafe.RemoteSummary(r))
		return
	}
	p.Log(fmt.Sprintf("  Group 已创建: %s", groupID))
	return
}

func (p *Provisioner) AddUserToGroup(storeID, groupID, userID string) error {
	r, code, e := p.Sess.IDStore("AWSIdentityStoreService.AddMemberToGroup", awsx.M{
		"IdentityStoreId": storeID,
		"GroupId":         groupID,
		"Member":          awsx.M{"MemberId": userID},
	})
	if e != nil {
		return fmt.Errorf("网络错误: %v", e)
	}
	if code == 200 {
		return nil
	}
	msg := ""
	if r != nil {
		msg = awsx.Str(r, "message") + awsx.Str(r, "Message")
		if strings.Contains(strings.ToLower(msg), "already") || strings.Contains(msg, "Conflict") {
			return nil
		}
		if msg == "" {
			msg = awsx.Str(r, "__type")
		}
	}
	return fmt.Errorf("[%d] %s", code, msg)
}

func (p *Provisioner) AssignGroupPlan(groupID, subType string) error {
	p.Log("  给 Group 分配订阅...")
	body := awsx.M{"principalId": groupID, "principalType": "GROUP", "subscriptionType": subType}

	lastCode, lastMsg := 0, ""
	r, code, _ := p.Base.QDev("AmazonQDeveloperService.CreateAssignment", body)
	if code == 200 {
		p.Log("  Group 订阅分配成功")
		return nil
	}
	if r != nil {
		msg := remoteMessage(r)
		if msg != "" {
			lastCode, lastMsg = code, msg
		}
		if isNotAuthorized(msg) {
			return fmt.Errorf("当前 AWS 账号没有权限开通订阅")
		}
		if strings.Contains(msg, "Conflict") || strings.Contains(awsx.Str(r, "__type"), "Conflict") {
			p.Log("  Group 已有订阅，跳过")
			return nil
		}
	}

	// UpdateAssignment 的响应体同样要留着。它以前被整个丢弃，失败只剩一句
	// "[400] 分配失败"：既判不出「没权限」（上层据此禁用母号），也没法从日志
	// 区分权限问题和 groupId 之类的参数问题。
	r2, code2, _ := p.Base.QDev("AmazonQDeveloperService.UpdateAssignment", body)
	if code2 == 200 {
		p.Log("  Group 订阅更新成功")
		return nil
	}
	if r2 != nil {
		if msg := remoteMessage(r2); msg != "" {
			lastCode, lastMsg = code2, msg
		}
	}
	if isNotAuthorized(lastMsg) {
		return fmt.Errorf("当前 AWS 账号没有权限开通订阅")
	}
	if lastMsg != "" {
		return fmt.Errorf("[%d] 分配失败: %s", lastCode, lastMsg)
	}
	return fmt.Errorf("[%d] 分配失败", code2)
}

func (p *Provisioner) AssignSubscription(principalID, principalType, subType string) error {
	body := awsx.M{"principalId": principalID, "principalType": principalType, "subscriptionType": subType}

	lastMsg := ""
	for attempt := 0; attempt < 3; attempt++ {
		r, code, _ := p.Sess.QDev("AmazonQDeveloperService.CreateAssignment", body)
		if code == 200 {
			return nil
		}

		msg := ""
		if r != nil {
			msg = remoteMessage(r)
			if msg != "" {
				lastMsg = msg
			}
			if isNotAuthorized(msg) {
				return fmt.Errorf("当前 AWS 账号没有权限开通订阅")
			}
		}

		// 订阅分配是账号级限流：被限流时唯一有用的动作是等久一点再发同一个
		// CreateAssignment，立刻改发 UpdateAssignment 只会再吃一次限流。
		// 限流有时带 429，有时是 200 以外的其他码 + "Too many requests" 文案，
		// 两种都按限流退避，退避时间随重试次数递增。
		if code == 429 || isThrottled(msg) {
			time.Sleep(time.Duration(8*(attempt+1)) * time.Second)
			continue
		}

		time.Sleep(time.Duration(2+rand.Intn(2)) * time.Second)
		_, code2, _ := p.Sess.QDev("AmazonQDeveloperService.UpdateAssignment", body)
		if code2 == 200 {
			return nil
		}
	}
	// 把远端最后一句错误带出去：单用户模式要靠它区分「位置分完了」和普通失败。
	if lastMsg != "" {
		return fmt.Errorf("订阅分配失败（重试已用尽）: %s", lastMsg)
	}
	return fmt.Errorf("订阅分配失败（重试已用尽）")
}

// seatExhaustedHints 是「订阅位置已经分不出来」的远端措辞。AWS 在不同接口上
// 分别用过配额、上限、席位几种说法，这里按关键字兜住。
var seatExhaustedHints = []string{
	"quota", "limit", "exceed", "maximum", "max number",
	"seat", "capacity", "insufficient", "no available",
}

// throttleHints 是限流措辞。限流里也常带 limit 字样，但它是「慢一点再来」而不是
// 「没位置了」，必须先排除，否则单用户模式会被一次限流骗着提前收工。
var throttleHints = []string{"throttl", "too many requests", "rate exceeded", "slow down"}

// notAuthorizedHints 是「这个 AWS 账号没有开订阅的权限」的远端措辞。AWS 有时回
// 整句 message，有时只回一个裸类型名，大小写也不统一，所以统一按小写子串兜。
var notAuthorizedHints = []string{"not authorized", "notauthorized", "unauthorized", "access denied", "accessdenied"}

// isNotAuthorized 判断远端这句话是不是权限不足。Group 模式和单用户模式共用同一
// 套口径：两边曾经各写各的匹配，Group 那份只认小写整句 "not authorized"，
// 于是 AccessDeniedException 这类响应被漏判成普通失败，母号该禁用时没被禁用。
func isNotAuthorized(msg string) bool {
	lower := strings.ToLower(msg)
	for _, h := range notAuthorizedHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// remoteMessage 取远端错误里最有信息量的一句：优先 message/Message，两者都空时
// 退回 __type——AWS 有些接口只回类型名不回 message，丢掉它就等于丢掉全部线索。
func remoteMessage(r map[string]interface{}) string {
	if r == nil {
		return ""
	}
	if msg := awsx.Str(r, "message") + awsx.Str(r, "Message"); msg != "" {
		return msg
	}
	return awsx.Str(r, "__type")
}

// isThrottled 判断远端这句话是不是限流。
func isThrottled(msg string) bool {
	lower := strings.ToLower(msg)
	for _, h := range throttleHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// isSeatExhausted 判断订阅分配失败是不是因为账号已经没有订阅位置了。
func isSeatExhausted(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if isThrottled(msg) {
		return false
	}
	for _, h := range seatExhaustedHints {
		if strings.Contains(msg, h) {
			return true
		}
	}
	return false
}

// subscribeTarget 是单用户模式下待发订阅的一个用户。
type subscribeTarget struct {
	UserID   string
	Username string
}

// subscribeConcurrency 是单用户模式发订阅的并发上限。订阅分配是 AWS 账号级
// 限流，跟出口 IP 无关——实测把它提到「API Key 并发」那一档，请求只会成片撞上
// "Too many requests"，退避重试也救不回来，所以这里固定 5，不跟随设置。
const subscribeConcurrency = 5

// assignEachUser 在单用户模式下并发给每个用户单独发订阅。位置分完之后剩下的
// 用户只会拿到配额类错误，这里把它们淘汰掉、只把成功的用户 ID 返回，所以实际
// 开出多少个号取决于账号还剩多少订阅位置，而不是请求的 count。
func (p *Provisioner) assignEachUser(targets []subscribeTarget, subType, tier string) (map[string]bool, error) {
	p.Log(fmt.Sprintf("[Step 6] 给 %d 个用户单独分配订阅 (档位 $%s, %d 并发)...", len(targets), tier, subscribeConcurrency))

	ok := make(map[string]bool, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, subscribeConcurrency)
	seatFull, denied := 0, false

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, t subscribeTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			err := p.AssignSubscription(t.UserID, "USER", subType)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok[t.UserID] = true
				p.Log(fmt.Sprintf("  [%d/%d] %s 订阅已分配", idx+1, len(targets), t.Username))
				return
			}
			switch {
			case strings.Contains(err.Error(), "没有权限"):
				denied = true
			case isSeatExhausted(err):
				seatFull++
			}
			p.Log(fmt.Sprintf("  [%d/%d] %s 订阅失败: %v", idx+1, len(targets), t.Username, err))
		}(i, t)
	}
	wg.Wait()

	// 一个都没成、而且失败原因是没权限，说明这个母号根本开不了订阅：
	// 交给上层按「母号不可用」处理，而不是当成一次空跑。
	if len(ok) == 0 && denied {
		return nil, fmt.Errorf("当前 AWS 账号没有权限开通订阅")
	}
	if seatFull > 0 {
		p.Log(fmt.Sprintf("[Step 6] 订阅位置已分完: 成功 %d，位置不足 %d", len(ok), seatFull))
	}
	p.Log(fmt.Sprintf("[Step 6] 订阅分配完成: %d/%d", len(ok), len(targets)))
	return ok, nil
}

// ── Step 6: 验证订阅 ────────────────────────────────────────────

func (p *Provisioner) VerifySubscription(instanceArn, userID string) (bool, string) {
	body := awsx.M{"instanceArn": instanceArn, "maxResults": 1000, "subscriptionRegion": p.Sess.Region}

	for i := 0; i < 6; i++ {
		r, code, _ := p.Sess.UserSub("AWSZornControlPlaneService.ListUserSubscriptions", body)
		if code != 200 {
			time.Sleep(3 * time.Second)
			continue
		}
		for _, sub := range awsx.Arr(r, "subscriptions") {
			s := sub.(map[string]interface{})
			if principal := awsx.Map(s, "principal"); principal != nil {
				if awsx.Str(principal, "user") == userID {
					st := awsx.Str(s, "status")
					if st == "" {
						st = "UNKNOWN"
					}
					return true, st
				}
			}
		}
		time.Sleep(3 * time.Second)
	}
	return false, "订阅列表中未找到该用户"
}

// ── 完整流程 ─────────────────────────────────────────────────────

// FullFlow 按默认的 Group 模式开号。
func (p *Provisioner) FullFlow(count int, tier string) ([]AccountResult, error) {
	return p.FullFlowMode(count, tier, config.GenModeGroup)
}

// FullFlowMode 按母号自己配置的模式开号：
//
//	GenModeGroup：建 Group → 用户全部加入 → 给 Group 发一次订阅。
//	GenModeUser： 不建 Group → 用户建好后，按「API Key 并发」并发给每个用户单独
//	             发订阅，能分到订阅位置的留下，分不到的丢弃。
func (p *Provisioner) FullFlowMode(count int, tier, mode string) ([]AccountResult, error) {
	subType, ok := subTypes[tier]
	if !ok {
		return nil, fmt.Errorf("未知订阅档位: %s (可选: 20/40/100/200)", tier)
	}

	p.Log("[Step 1] 检查 Organization...")
	p.EnsureOrganization()

	p.Log("[Step 2] 检查 Identity Center...")
	instanceArn, storeID, startURL, err := p.EnsureIdentityCenter()
	if err != nil {
		return nil, fmt.Errorf("Identity Center: %v", err)
	}

	p.Log("[Step 3] 检查 Kiro Profile...")
	profileArn, appArn, err := p.EnsureProfile(instanceArn)
	if err != nil {
		return nil, fmt.Errorf("Kiro Profile: %v", err)
	}
	profileRegion := p.Base.Region
	if parts := strings.Split(profileArn, ":"); len(parts) > 3 && parts[3] != "" {
		profileRegion = parts[3]
	}
	p.Log(fmt.Sprintf("  profileArn=%s (region=%s) app=%s", profileArn, profileRegion, appArn))

	profileName := fmt.Sprintf("KiroProfile-%s", p.Base.Region)
	p.Log("[Step 3.5] 开启 API Key 功能...")
	if err := p.EnableAPIKeys(profileArn, profileName, instanceArn, profileRegion); err != nil {
		p.Log(fmt.Sprintf("  开启 API Key 失败: %v (继续)", err))
	} else {
		p.Log("  API Key 功能已开启")
	}

	p.Log("[Step 3.6] 开启超刷 (overage)...")
	if err := p.EnableOverage(profileArn, profileName, instanceArn, profileRegion); err != nil {
		p.Log(fmt.Sprintf("  开启超刷失败: %v (继续)", err))
	} else {
		p.Log("  超刷已开启")
	}

	if mdls, e := p.GetKiroModels(profileRegion); e != nil {
		p.Log(fmt.Sprintf("  获取模型列表失败: %v", e))
	} else {
		p.Models = mdls
		p.Log(fmt.Sprintf("  可用模型: %d 个", len(mdls)))
	}

	mode = config.NormalizeGenMode(mode)
	workers := p.APIKeyWorkers
	if workers < 1 {
		workers = 5
	}

	// Step 4: 只有 Group 模式需要 Group；单用户模式的订阅在 Step 6 直接发给用户。
	groupID := ""
	if mode == config.GenModeGroup {
		p.Log("[Step 4] 创建/查找 Group...")
		groupID, err = p.EnsureGroup(storeID)
		if err != nil {
			return nil, fmt.Errorf("Group 创建失败: %v", err)
		}
		p.Log(fmt.Sprintf("  Group: %s", groupID))
	} else {
		p.Log("[Step 4] 单用户模式: 不建 Group，订阅稍后按用户单独分配")
	}

	// Step 5: 创建用户（Group 模式顺带加入 Group）
	p.Log(fmt.Sprintf("[Step 5] 开始创建 %d 个用户 (5 并发)...", count))

	type accountForKey struct {
		Username, OTP, NewPW string
	}
	type userResult struct {
		idx      int
		username string
		userID   string
		otp      string
		newPW    string
		ok       bool
	}

	ch := make(chan userResult, count)
	sem5 := make(chan struct{}, 5)
	var wg5 sync.WaitGroup

	for i := 0; i < count; i++ {
		wg5.Add(1)
		go func(idx int) {
			defer wg5.Done()
			sem5 <- struct{}{}
			defer func() { <-sem5 }()

			username := "u" + idgen.ID()[:8]
			userID, otpPassword, err := p.CreateUser(storeID, username)
			if err != nil {
				p.Log(fmt.Sprintf("  [%d/%d] %s 创建失败: %v", idx+1, count, username, err))
				ch <- userResult{idx: idx, ok: false}
				return
			}
			if mode == config.GenModeGroup {
				if err := p.AddUserToGroup(storeID, groupID, userID); err != nil {
					p.Log(fmt.Sprintf("  [%d/%d] %s 加入 Group 失败: %v", idx+1, count, username, err))
					ch <- userResult{idx: idx, ok: false}
					return
				}
				p.Log(fmt.Sprintf("  [%d/%d] %s 已加入 Group", idx+1, count, username))
			} else {
				p.Log(fmt.Sprintf("  [%d/%d] %s 已创建", idx+1, count, username))
			}
			ch <- userResult{idx: idx, username: username, userID: userID, otp: otpPassword, newPW: idgen.Key("Kp")[4:14] + "!aA1", ok: true}
		}(i)
	}
	wg5.Wait()
	close(ch)

	var created []userResult
	for ur := range ch {
		if ur.ok {
			created = append(created, ur)
		}
	}
	p.Log(fmt.Sprintf("[Step 5] 用户创建完成: %d/%d", len(created), count))

	// Step 6: 发订阅。Group 模式一次发给 Group；单用户模式并发发给每个用户，
	// 分不到位置的用户直接淘汰，剩下的继续走 API Key。
	if len(created) > 0 {
		if mode == config.GenModeGroup {
			p.Log(fmt.Sprintf("[Step 6] 给 Group 分配订阅 (档位 $%s)...", tier))
			if err := p.AssignGroupPlan(groupID, subType); err != nil {
				return nil, fmt.Errorf("Group 订阅分配失败: %v", err)
			}
		} else {
			targets := make([]subscribeTarget, 0, len(created))
			for _, ur := range created {
				targets = append(targets, subscribeTarget{UserID: ur.userID, Username: ur.username})
			}
			subscribed, err := p.assignEachUser(targets, subType, tier)
			if err != nil {
				return nil, err
			}
			var kept []userResult
			for _, ur := range created {
				if subscribed[ur.userID] {
					kept = append(kept, ur)
				}
			}
			created = kept
		}
	}

	var accountsForKey []accountForKey
	var results []AccountResult
	var userIDs []string
	for _, ur := range created {
		accountsForKey = append(accountsForKey, accountForKey{ur.username, ur.otp, ur.newPW})
		results = append(results, AccountResult{
			Username: ur.username, Password: ur.newPW, StartURL: startURL,
			UserID: ur.userID, Region: p.Base.Region,
		})
		userIDs = append(userIDs, ur.userID)
	}

	if len(results) > 0 {
		p.Log("[Step 6] 等待首个用户订阅生效...")
		for attempt := 0; attempt < 12; attempt++ {
			ok, st := p.VerifySubscription(instanceArn, userIDs[0])
			if ok {
				p.Log(fmt.Sprintf("  %s → %s，继续", results[0].Username, st))
				results[0].SubStatus = st
				break
			}
			time.Sleep(5 * time.Second)
		}
	}

	// Step 7: 冷却等待 → 登录 + 改密码 + 创建 API Key
	if len(accountsForKey) == 0 {
		p.Log("无需创建 API Key (没有成功的用户)")
		return results, nil
	}
	if profileArn == "" {
		p.Log("[!] 无 profileArn，跳过 API Key 创建")
		return results, nil
	}

	p.Log(fmt.Sprintf("[Step 7] 开始创建 API Key (%d 个, %d 并发, profile=%s)...", len(accountsForKey), workers, profileArn[:min(40, len(profileArn))]))

	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	keyOK := 0

	for i, acc := range accountsForKey {
		wg.Add(1)
		go func(idx int, a accountForKey) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			result, err := sso.CreateAPIKeyForUserFull(a.Username, a.OTP, startURL, a.NewPW,
				profileArn, profileRegion, p.YesCaptchaKey, p.Proxy, p.Log)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				p.Log(fmt.Sprintf("  [%d/%d] %s API Key 失败: %v", idx+1, len(accountsForKey), a.Username, err))
				return
			}
			results[idx].APIKey = result.RawKey
			if sessJSON, e := json.Marshal(result.Session); e == nil {
				results[idx].SessionCookie = string(sessJSON)
			}
			keyOK++
		}(i, acc)
	}
	wg.Wait()

	p.Log(fmt.Sprintf("[Step 7] 完成: %d/%d 获取到 API Key", keyOK, len(results)))
	return results, nil
}

// ── 从 Store 触发完整开号 ────────────────────────────────────────
