#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

// Struct for telemetry events passed to Go
struct drop_event {
    __u32 src_ip;
    __u32 reason_code; // 1 = Revoked, 2 = Stale Ratchet
};

// The Bloom Filter Map (Sharded Revocation List)
struct {
    __uint(type, BPF_MAP_TYPE_BLOOM_FILTER);
    __uint(max_entries, 100000);
    __uint(key_size, sizeof(__u64)); // Device/Session Hash
} revocation_filter SEC(".maps");

// Ring Buffer for Zero-Copy Telemetry
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB buffer
} telemetry_ring SEC(".maps");

SEC("xdp")
int aegis_bouncer(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;

    // 1. Extract the Aegis Header/Session Hash (Simplified for demo)
    // In production, this would be a custom offset in the UDP payload
    __u64 session_hash = (__u64)ip->saddr; 

    // 2. The "Double-Blind" Check: Is this hash in the Bloom Filter?
    long ret = bpf_map_peek_elem(&revocation_filter, &session_hash);
    
    if (ret == 0) {
        // MATCH FOUND: The device is likely revoked
        struct drop_event *e;
        e = bpf_ringbuf_reserve(&telemetry_ring, sizeof(*e), 0);
        if (e) {
            e->src_ip = ip->saddr;
            e->reason_code = 1; // REASON: REVOKED
            bpf_ringbuf_submit(e, 0);
        }
        return XDP_DROP; // KILLED AT THE METAL
    }

    return XDP_PASS; // LEGIT TRAFFIC
}

char _license[] SEC("license") = "GPL";
