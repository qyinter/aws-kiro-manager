package config

// 开号模式挂在每个 AK/SK（母号）上，添加母号时配置，开号时按账号级别取用：
//
//	GenModeGroup：建一个 Group，把这批用户全加进去，给 Group 发一次订阅（默认，历史行为）。
//	GenModeUser： 不建 Group，用户建好后并发给每个用户单独发订阅，能分到订阅位置的
//	              留下，位置分完之后失败的直接淘汰——实际开出多少取决于账号还剩多少位置。
//
// 常量放在 config 这个叶子包里，让数据层（store）和开号流程（kiro）共用同一份
// 取值，不必互相依赖。
const (
	GenModeGroup = "group"
	GenModeUser  = "user"
)

// NormalizeGenMode 把任意来源的模式值收敛成两个合法值之一。未知值（老数据、
// 手工改库、请求里的脏参数）一律按默认的 Group 模式处理，开号流程因此永远
// 不会走进未定义分支。
func NormalizeGenMode(mode string) string {
	if mode == GenModeUser {
		return GenModeUser
	}
	return GenModeGroup
}

// GenModeLabel 是给日志和界面用的中文名。
func GenModeLabel(mode string) string {
	if NormalizeGenMode(mode) == GenModeUser {
		return "用户单独分配"
	}
	return "Group 统一订阅"
}
