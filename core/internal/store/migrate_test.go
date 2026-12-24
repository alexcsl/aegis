package store_test

import (
	"context"
	"testing"

	"github.com/aegis-ai/aegis/internal/store"
	"github.com/aegis-ai/aegis/internal/testdb"
)

func TestConcurrentMigrationsOnFreshDatabase(t *testing.T) {
	db := testdb.New(t)
	instances := make([]*store.Store, 4)
	for i := range instances {
		instances[i] = db.Connect(t)
	}
	for round := 0; round < 5; round++ {
		db.Exec(t, "DROP TABLE pending_decisions, traces, tool_calls, sessions")
		errs := make(chan error, len(instances))
		for _, s := range instances {
			go func() { errs <- s.Migrate(context.Background()) }()
		}
		for range instances {
			if err := <-errs; err != nil {
				t.Errorf("round %d: %v", round, err)
			}
		}
	}
}
