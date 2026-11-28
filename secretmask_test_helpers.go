package main

import (
	"encoding/json"
	"errors"
	"time"
)

func mustJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func nowTime() time.Time  { return time.Now() }
func zeroTime() time.Time { return time.Time{} }

func errFake(s string) error { return errors.New(s) }
