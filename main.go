package main

import (
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Generate Go bindings from the C code
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go aegis aegis_xdp.c

func main() {
	// 1. Remove memlock limits for eBPF maps
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// 2. Load the compiled BPF objects into the kernel
	objs := aegisObjects{}
	if err := loadAegisObjects(&objs, nil); err != nil {
		log.Fatalf("Loading objects: %v", err)
	}
	defer objs.Close()

	// 3. Attach XDP program to the network interface (e.g., eth0)
	ifaceName := "eth0"
	iface, _ := net.InterfaceByName(ifaceName)
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.AegisBouncer,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("Could not attach XDP: %v", err)
	}
	defer l.Close()

	log.Printf("AEGIS Shield Active on %s. Monitoring for Ghost Traffic...", ifaceName)

	// 4. Start Telemetry Reader (Ring Buffer)
	rd, err := ringbuf.NewReader(objs.TelemetryRing)
	if err != nil {
		log.Fatalf("Opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	// 5. Async Telemetry Loop (The "Heatmap" Feeder)
	go func() {
		for {
			record, err := rd.Read()
			if err != nil {
				continue
			}
			// Parse the event from the kernel
			// In the real console, this pushes to the Next.js UI via WebSocket
			log.Printf("XDP_DROP: Unauthorized packet detected from IP: %v", record.RawSample)
		}
	}()

	// Wait for termination
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
}
