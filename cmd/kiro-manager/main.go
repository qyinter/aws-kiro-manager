// Command kiro-manager 启动 Kiro Key 管理服务：打开数据库、拉起后台巡检与
// 用量监控，然后把 HTTP 路由交给 api 包。本文件只做依赖组装和生命周期管理。
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kiro-manager/internal/api"
	"kiro-manager/internal/checker"
	"kiro-manager/internal/livelog"
	"kiro-manager/internal/store"
	"kiro-manager/internal/usage"
)

func main() {
	// 先装好实时日志写入器，再做数据库迁移，这样启动阶段的完整性告警既能进
	// 进程日志，也能在服务起来后从管理端实时控制台看到。
	livelog.Setup()

	addr := flag.String("addr", ":9090", "listen address")
	// 默认写进 data/ 子目录：本地直接跑和容器里挂载 /app/data 是同一套布局，
	// 数据库、WAL 和 admin.key 都集中在这一个目录，备份或挂卷只需要带走它。
	dbPath := flag.String("db", "data/data.db", "database file path")
	adminKey := flag.String("admin-key", "", "initial admin key (auto-generated if empty)")
	flag.Parse()

	db, err := store.NewStore(*dbPath)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()

	if err := db.EnsureAdmin(*adminKey); err != nil {
		log.Fatalf("admin setup: %v", err)
	}
	if err := db.CleanStaleGenLogs(); err != nil {
		log.Printf("清理遗留开号日志失败，服务继续启动: %v", err)
	}

	ck := checker.NewChecker(db)
	um := usage.NewMonitor(db)

	mux := http.NewServeMux()
	api.Routes(mux, db, ck, um)

	go ck.Run()
	go um.Run()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.SecurityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("Kiro Manager started: http://localhost%s", *addr)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	ck.Stop()
	um.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	log.Println("stopped")
}
