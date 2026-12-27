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

// Port zero cannot have an OS owner. Exercise the same lookup and match
// paths as captured packets without installing a driver.
static RuleAction unknown(const char *host, UINT16 port, BOOL udp, UINT32 want_id)
{
    UINT8 ip6[16], src6[16] = {0};
    UINT32 ip, id = 0;
    DWORD pid = 1;
    RuleAction action;
    if (inet_pton(AF_INET6, host, ip6) == 1)
        action = check_process_rule_v6(src6, 0, ip6, port, udp, &pid, &id);
    else {
        assert(inet_pton(AF_INET, host, &ip) == 1);
        action = check_process_rule(0, 0, 0, ip, port, udp, &pid, &id);
    }
    assert(pid == 0 && id == want_id);
    return action;
}

static void check_strict(void)
{
    UINT32 proxy = ProxyBridge_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 1080, "", "", FALSE);
    assert(proxy);
    assert(ProxyBridge_AddRule("game.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_DIRECT, 0, FALSE));
    assert(ProxyBridge_AddRule("*", "10.0.0.0/8;fc00::/7;203.0.113.0/24;2001:db8::/32",
                               "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_DIRECT, 0, FALSE));
    assert(ProxyBridge_AddRule("*", "*", "8080", "*", RULE_PROTOCOL_TCP, RULE_ACTION_DIRECT, 0, FALSE));
    assert(ProxyBridge_AddRule("*", "*", "*", "server.test", RULE_PROTOCOL_BOTH, RULE_ACTION_DIRECT, 0, FALSE));
    assert(ProxyBridge_AddRule("*", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, proxy, FALSE));
    dns_cache_store(htonl(0xc0000201), "server.test");
    ProxyBridge_SetUnknownProcessPolicy(RULE_ACTION_BLOCK, 0);
    const char *direct[] = {"10.1.2.3", "fd00::4", "203.0.113.5", "2001:db8::5", "192.0.2.1",
        "127.2.3.4", "::1", "::ffff:127.2.3.4", "169.254.1.2", "fe80::1", "255.255.255.255", "224.1.2.3", "ff02::1"};
    for (size_t i = 0; i < ARRAYSIZE(direct); ++i)
        assert(unknown(direct[i], 443, TRUE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("8.8.8.8", 67, TRUE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("8.8.8.8", 68, TRUE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("2001:4860::1", 546, TRUE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("2001:4860::1", 547, TRUE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("8.8.8.8", 8080, FALSE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("8.8.8.8", 8080, TRUE, 0) == RULE_ACTION_BLOCK);
    assert(unknown("2001:4860::1", 443, FALSE, 0) == RULE_ACTION_BLOCK);
    // A socket event with a nonexistent PID exercises the missing-name path.
    sockmap_note_udp(53826, FALSE, 0xfffffffe);
    assert(check_process_rule(0, 53826, 0, htonl(0x08080808), 443, TRUE, NULL, NULL) == RULE_ACTION_BLOCK);
    assert(g_session_counts.missing_path == 1);
    ProxyBridge_SetUnknownProcessPolicy(RULE_ACTION_PROXY, proxy);
    assert(unknown("10.0.0.1", 443, FALSE, 0) == RULE_ACTION_DIRECT);
    assert(unknown("8.8.8.8", 443, TRUE, proxy) == RULE_ACTION_PROXY);
    assert(unknown("8.8.8.8", 443, FALSE, proxy) == RULE_ACTION_PROXY);
    assert(unknown("2001:4860::1", 443, FALSE, 0) == RULE_ACTION_BLOCK);
    g_relay_status = RELAY_TCP6;
    assert(unknown("2001:4860::1", 443, FALSE, proxy) == RULE_ACTION_PROXY);
    assert(unknown("2001:4860::1", 443, TRUE, 0) == RULE_ACTION_BLOCK);
    g_relay_status |= RELAY_UDP6;
    assert(unknown("2001:4860::1", 443, TRUE, proxy) == RULE_ACTION_PROXY);
    ProxyBridge_SetUnknownProcessPolicy(RULE_ACTION_PROXY, 999);
    assert(unknown("8.8.8.8", 443, TRUE, 0) == RULE_ACTION_BLOCK);
    assert(g_session_counts.strict_proxy == 4 && g_session_counts.strict_block == 6);
    assert(g_session_counts.ipv6_block == 2);
    assert(!ProxyBridge_Stop());
    assert(unknown("8.8.8.8", 443, TRUE, 0) == RULE_ACTION_DIRECT);
}

int main(void)
{
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    dns_cache_init();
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
    assert(check_process_rule(0, 0, 0, 0, 443, TRUE, &pid, NULL) == RULE_ACTION_DIRECT);
    assert(!pid && g_session_counts.unknown_pid == 1);
    assert(usable_action(RULE_ACTION_PROXY, 123, TRUE) == RULE_ACTION_DIRECT);
    assert(g_session_counts.proxy_fallback == 1);
    clear_pid_cache();
    check_strict();
    WSACleanup();
    free(g_pidtbl_buf);
    puts("Core routing tests passed");
    return 0;
}
