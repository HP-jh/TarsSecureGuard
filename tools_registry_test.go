package main

import "testing"

// v5.5.90：注册表拆组后，键与 Tool.Name 由 mergeTools 单点维护。
// 这个测试守住三条不变量，防止以后新增工具时又出现两处名称不一致。
func TestToolRegistryInvariants(t *testing.T) {
	initTools()
	registerV322Tools()
	if len(tools) == 0 {
		t.Fatal("工具注册表为空")
	}
	for key, tool := range tools {
		if tool.Name != key {
			t.Errorf("工具键与 Name 不一致: key=%q name=%q", key, tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("工具 %q 缺少描述", key)
		}
		if tool.Handler == nil {
			t.Errorf("工具 %q 缺少 Handler", key)
		}
	}
	if len(tools) < 30 {
		t.Errorf("工具数量异常偏少: %d", len(tools))
	}
}
