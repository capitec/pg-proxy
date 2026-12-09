package vstore

import (
	"context"
	"testing"

	"github.com/redis/go-redis/v9"
)

// A command that ended in redis.Nil is a plain miss, not an error.
func TestResult_NilIsMiss(t *testing.T) {
	cmd := redis.NewStringCmd(context.Background())
	cmd.SetErr(redis.Nil)
	s := New(redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"}), Options{})
	defer func() { _ = s.Client().Close() }()
	v, found, err := s.Result("k", cmd)
	if v != nil || found || err != nil {
		t.Errorf("Result(nil) = %v, %v, %v; want a plain miss", v, found, err)
	}
}
