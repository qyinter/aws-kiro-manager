package store

import "testing"

func TestWebhookLogsPoolFilter(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	logs := []WebhookLog{
		{PoolID: "pool-a", Event: "new_keys_available", EventID: "e1", UserName: "alice", Status: "ok"},
		{PoolID: "pool-a,pool-b", Event: "all_keys_dead", EventID: "e2", UserName: "alice", Status: "fail", Error: "超时", Attempt: 2},
		{PoolID: "pool-b", Event: "new_keys_available", EventID: "e3", UserName: "bob", Status: "ok"},
		{PoolID: "", Event: "test", EventID: "e4", UserName: "bob", Status: "ok"},
	}
	for _, l := range logs {
		if err := s.AddWebhookLog(l); err != nil {
			t.Fatalf("写入投递记录失败: %v", err)
		}
	}

	all, total, err := s.ListWebhookLogsPage("", "", NormalizePage(1, 20))
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 || len(all) != 4 {
		t.Fatalf("不过滤应返回 4 条: total=%d len=%d", total, len(all))
	}

	// 单母号过滤要同时命中单值行和逗号连接的多母号行
	byA, total, err := s.ListWebhookLogsPage("pool-a", "", NormalizePage(1, 20))
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(byA) != 2 {
		t.Fatalf("pool-a 过滤应返回 2 条: total=%d len=%d", total, len(byA))
	}
	for _, l := range byA {
		if l.PoolID != "pool-a" && l.PoolID != "pool-a,pool-b" {
			t.Fatalf("pool-a 过滤命中了错误的行: %q", l.PoolID)
		}
	}

	// 母号 ID 是另一个的子串时不能误命中
	if _, total, err = s.ListWebhookLogsPage("pool", "", NormalizePage(1, 20)); err != nil || total != 0 {
		t.Fatalf("子串不应命中: total=%d err=%v", total, err)
	}

	byEvent, total, err := s.ListWebhookLogsPage("pool-b", "all_keys_dead", NormalizePage(1, 20))
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(byEvent) != 1 || byEvent[0].EventID != "e2" {
		t.Fatalf("母号+事件组合过滤错误: total=%d", total)
	}
	if byEvent[0].Attempt != 2 || byEvent[0].Error != "超时" || byEvent[0].Status != "fail" {
		t.Fatalf("行内容不完整: %+v", byEvent[0])
	}
}
