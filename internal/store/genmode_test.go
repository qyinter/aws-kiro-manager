package store

import (
	"kiro-manager/internal/config"
	"testing"
)

func TestPoolGenModePersists(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	groupID, err := s.AddPool("AK-G", "SK-G", "us-east-1", "group")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := s.AddPoolMode("AK-U", "SK-U", "us-east-1", "user", config.GenModeUser)
	if err != nil {
		t.Fatal(err)
	}

	// AddPool 不带模式时按默认的 Group 走，指定 user 的那条要原样存下来。
	g, err := s.GetPool(groupID)
	if err != nil || g.GenMode != config.GenModeGroup {
		t.Fatalf("默认母号模式应为 group，得到 %q (err=%v)", g.GenMode, err)
	}
	u, err := s.GetPool(userID)
	if err != nil || u.GenMode != config.GenModeUser {
		t.Fatalf("单用户母号模式应为 user，得到 %q (err=%v)", u.GenMode, err)
	}

	if err := s.UpdatePoolGenMode(groupID, config.GenModeUser); err != nil {
		t.Fatal(err)
	}
	g, _ = s.GetPool(groupID)
	if g.GenMode != config.GenModeUser {
		t.Fatalf("切换后模式应为 user，得到 %q", g.GenMode)
	}

	// 脏值不该把开号流程带进未定义分支，一律回落到默认模式。
	if err := s.UpdatePoolGenMode(groupID, "nonsense"); err != nil {
		t.Fatal(err)
	}
	g, _ = s.GetPool(groupID)
	if g.GenMode != config.GenModeGroup {
		t.Fatalf("非法模式应回落为 group，得到 %q", g.GenMode)
	}

	rows, _, err := s.ListPoolPage(Page{Page: 1, Size: 50})
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	for _, r := range rows {
		modes[r.ID] = r.GenMode
	}
	if modes[userID] != config.GenModeUser || modes[groupID] != config.GenModeGroup {
		t.Fatalf("分页列表模式不对: %+v", modes)
	}
}

// 老库里的母号行没有 gen_mode 值，读出来必须是默认的 Group 模式，而不是空串。
func TestPoolGenModeLegacyRowDefaults(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.AddPool("AK-OLD", "SK-OLD", "us-east-1", "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE pool SET gen_mode=NULL WHERE id=?", id); err != nil {
		t.Fatal(err)
	}

	p, err := s.GetPool(id)
	if err != nil || p.GenMode != config.GenModeGroup {
		t.Fatalf("历史母号应回落为 group，得到 %q (err=%v)", p.GenMode, err)
	}
	list, err := s.ListPool()
	if err != nil || len(list) != 1 || list[0].GenMode != config.GenModeGroup {
		t.Fatalf("ListPool 未回落为 group: %+v (err=%v)", list, err)
	}
	if _, err := s.GetActivePool(); err != nil {
		t.Fatalf("GetActivePool 失败: %v", err)
	}
}
