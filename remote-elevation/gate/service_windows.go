package main

import (
	"context"
	"net/http"
	"time"

	"golang.org/x/sys/windows/svc"
)

const serviceName = "OpenCodeElevationGate"

type gateService struct {
	g    *gate
	addr string
}

func (s *gateService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	s.g.audit("service-start", "addr="+s.addr)

	srv := &http.Server{Addr: s.addr, Handler: s.g.routes()}
	go func() { _ = srv.ListenAndServe() }()

	changes <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		c := <-r
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			s.g.audit("service-stop")
			return false, 0
		}
	}
}

func runWindowsServiceIfService(g *gate, addr string) bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}
	if err := svc.Run(serviceName, &gateService{g: g, addr: addr}); err != nil {
		g.audit("service-error", "error="+err.Error())
	}
	return true
}
