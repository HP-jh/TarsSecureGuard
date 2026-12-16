package main

// llm_io.go —— LLM 出站响应体读取的稳定性边界。
//
// 入站已有 maxBodyBytes(5MB) 限制，但模型/云端 provider 的返回此前直接
// io.ReadAll 且忽略错误：一个超大或中途断开的响应可能把内存顶高，甚至把
// 不完整 JSON 当成功结果解析。这里统一做大小上限和读取错误检查。

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxLLMResponseBytes 单次 LLM 出站响应体上限。流式响应尚未接入，整包缓冲
// 32MB 已远高于常规非流式 JSON（含多模态文本）需求。
var maxLLMResponseBytes int64 = 32 << 20

var (
	errLLMResponseEmpty    = errors.New("上游响应体为空")
	errLLMResponseTooLarge = errors.New("上游响应体超过上限")
)

// readLLMResponse 读取上游响应体：超过上限或读取失败均返回错误。
func readLLMResponse(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, errLLMResponseEmpty
	}
	data, err := io.ReadAll(io.LimitReader(r, maxLLMResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取上游响应失败: %w", err)
	}
	if int64(len(data)) > maxLLMResponseBytes {
		return nil, fmt.Errorf("%w（上限 %d 字节）", errLLMResponseTooLarge, maxLLMResponseBytes)
	}
	return data, nil
}

// upstreamErrorDetail 截断上游错误响应，避免把整包 HTML/JSON 或敏感信息
// 原样拼进错误串再回显给调用方。
func upstreamErrorDetail(data []byte) string {
	s := strings.TrimSpace(string(data))
	if s == "" {
		return ""
	}
	r := []rune(s)
	const maxRunes = 512
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "...(truncated)"
	}
	return s
}
