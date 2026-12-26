// Link the same MSVC objects as the DLL. No driver, network, or elevation required.
#include "pb_internal.h"
#include <assert.h>
#include <stdio.h>

static void check_udp(BOOL v6)
{
    const UINT16 port = 53825;
    const UINT32 ip = 0x0100007f;
    const UINT8 ip6[16] = { 0x20, 1, 0xd, 0xb8, 1 };
    const void *dst = v6 ? (const void *)ip6 : (const void *)&ip;

    sockmap_note_udp(port, v6, 101);
    assert(!udp_flow_validate(port, v6, ip, ip6, 443));
    assert(sockmap_lookup_udp(port, v6) == 101);
    assert(!sockmap_lookup_tcp(port));
    if (v6) add_connection_v6(port, TRUE, ip6, ip6, 443, 1, 101, 1);
    else add_connection(port, TRUE, ip, ip, 443, 1, 101, 1);
    cache_pid(ip, port, 101, TRUE);
    udp_direct_remember(v6, dst, port, 444);
    sockmap_note_udp(port, v6, 101);
    assert(!udp_flow_validate(port, v6, ip, ip6, 444));
    assert(udp_direct_cached(v6, dst, port, 444));
    assert(udp_flow_validate(port, v6, ip, ip6, 443));
    assert(udp_flow_get(port, v6, 1, 0, NULL, NULL, NULL));

    sockmap_note_udp(port, v6, 202);
    assert(!udp_flow_get(port, v6, 0, 1, NULL, NULL, NULL));
    assert(!udp_flow_validate(port, v6, ip, ip6, 443));
    assert(!udp_direct_cached(v6, dst, port, 444));
    assert(!get_cached_pid(ip, port, TRUE));
    assert((v6 ? get_process_id_from_udp_connection_v6(ip6, port)
               : get_process_id_from_udp_connection(ip, port)) == 202);
    assert(get_cached_pid(ip, port, FALSE) == 303);
}

int main(void)
{
    assert(ProxyBridge_GetRelayStatus() == 0);
    assert(MAX_PROCESS_NAME >= 3 * 1024);
    assert(!match_process_list("C:\\Games\\app.exe", "app.exe"));
    assert(!match_process_list("C:\\Games\\app.exe", "D:\\Other\\app.exe"));
    cache_pid(0x0100007f, 53825, 303, FALSE);
    check_udp(FALSE);
    assert(!sockmap_lookup_udp(53825, TRUE));
    check_udp(TRUE);
    assert(sockmap_lookup_udp(53825, FALSE) == 202);

    // UDP port zero cannot have an owner. A TCP cache entry must not supply it.
    DWORD pid = 1;
    cache_pid(0, 0, 303, FALSE);
    assert(check_process_rule(0, 0, 0, 443, TRUE, &pid, NULL) == RULE_ACTION_DIRECT);
    assert(!pid && g_session_counts.unknown_pid == 1);
    assert(usable_action(RULE_ACTION_PROXY, 123, TRUE) == RULE_ACTION_DIRECT);
    assert(g_session_counts.proxy_fallback == 1);
    clear_pid_cache();
    free(g_pidtbl_buf);
    puts("Core routing tests passed");
    return 0;
}
