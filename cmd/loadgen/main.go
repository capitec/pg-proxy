// Package main provides a load generator for testing pgproxy masking performance
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

var queries = []string{
	"SELECT * FROM users LIMIT 10",
	"SELECT id, email, username FROM users WHERE id = $1",
	"SELECT * FROM orders LIMIT 10",
	"SELECT id, user_id, total_amount, status FROM orders WHERE id = $1",
	"SELECT * FROM products LIMIT 10",
	"SELECT id, name, price FROM products WHERE id = $1",
	"SELECT u.id, u.email, o.total_amount FROM users u JOIN orders o ON u.id = o.user_id LIMIT 5",
	"SELECT * FROM categories",
	"SELECT p.name, p.price, c.name as category FROM products p JOIN categories c ON p.category_id = c.id LIMIT 10",
	"SELECT COUNT(*) FROM users",
}

func main() {
	// Parse flags
	connStr := flag.String("conn", "postgres://testuser:testpass@localhost:5432/testdb?sslmode=disable", "PostgreSQL connection string")
	workers := flag.Int("workers", 10, "Number of concurrent workers")
	duration := flag.Duration("duration", 30*time.Second, "Test duration")
	rampUp := flag.Duration("rampup", 5*time.Second, "Ramp-up time")
	flag.Parse()

	log.Printf("Load Generator Configuration:")
	log.Printf("  Connection: %s", *connStr)
	log.Printf("  Workers: %d", *workers)
	log.Printf("  Duration: %s", *duration)
	log.Printf("  Ramp-up: %s", *rampUp)

	// Connect to database
	db, err := sql.Open("pgx", *connStr)
	if err != nil {
		log.Fatalf("Failed to connect: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("Failed to close database: %v", err)
		}
	}()

	db.SetMaxOpenConns(*workers + 5)
	db.SetMaxIdleConns(*workers)

	// Test connection
	if err := db.PingContext(context.Background()); err != nil {
		log.Fatalf("Failed to ping database: %v", err)
	}
	log.Println("Connected to database")

	// Stats
	var totalQueries atomic.Int64
	var totalErrors atomic.Int64
	var totalLatency atomic.Int64

	// Context for cancellation
	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()

	// Start workers
	var wg sync.WaitGroup
	startTime := time.Now()

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		workerID := i

		// Stagger worker starts during ramp-up
		delay := time.Duration(float64(*rampUp) * float64(i) / float64(*workers))

		go func() {
			defer wg.Done()
			time.Sleep(delay)

			for {
				select {
				case <-ctx.Done():
					return
				default:
					// Pick a random query
					queryIdx := rand.Intn(len(queries))
					query := queries[queryIdx]

					// Execute query
					queryStart := time.Now()
					var err error

					if queryIdx == 1 || queryIdx == 3 || queryIdx == 5 {
						// Queries with parameters
						id := rand.Intn(100) + 1
						_, err = db.ExecContext(ctx, query, id)
					} else {
						_, err = db.ExecContext(ctx, query)
					}

					latency := time.Since(queryStart)

					if err != nil {
						if ctx.Err() == nil {
							totalErrors.Add(1)
							log.Printf("Worker %d error: %v", workerID, err)
						}
					} else {
						totalQueries.Add(1)
						totalLatency.Add(latency.Microseconds())
					}

					// Small delay between queries
					time.Sleep(time.Duration(rand.Intn(50)) * time.Millisecond)
				}
			}
		}()
	}

	// Progress reporter
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				elapsed := time.Since(startTime)
				queries := totalQueries.Load()
				errors := totalErrors.Load()
				avgLatency := float64(0)
				if queries > 0 {
					avgLatency = float64(totalLatency.Load()) / float64(queries) / 1000
				}
				qps := float64(queries) / elapsed.Seconds()

				log.Printf("Progress: %d queries, %d errors, %.2f QPS, %.2f ms avg latency",
					queries, errors, qps, avgLatency)
			}
		}
	}()

	// Wait for completion
	wg.Wait()

	// Final stats
	elapsed := time.Since(startTime)
	queries := totalQueries.Load()
	errors := totalErrors.Load()
	avgLatency := float64(0)
	if queries > 0 {
		avgLatency = float64(totalLatency.Load()) / float64(queries) / 1000
	}

	log.Println("\n========== Final Results ==========")
	log.Printf("Duration: %s", elapsed.Round(time.Second))
	log.Printf("Total Queries: %d", queries)
	log.Printf("Total Errors: %d", errors)
	log.Printf("Queries/Second: %.2f", float64(queries)/elapsed.Seconds())
	log.Printf("Avg Latency: %.2f ms", avgLatency)
	log.Printf("Error Rate: %.2f%%", float64(errors)/float64(queries+errors)*100)
}
