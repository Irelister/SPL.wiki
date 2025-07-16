<details><summary>T1041 – Exfiltration Over C2 Channel</summary>

<br>

1. **Large DNS responses or unusual DNS data size (possible DNS tunneling/exfiltration)**

```spl
index=bro sourcetype=corelight_dns
| stats avg(response_length) as avg_resp_len, max(response_length) as max_resp_len by query
| where max_resp_len > 500
```

2. **Frequent DNS TXT record queries (often abused for data exfiltration)**

```spl
index=bro sourcetype=corelight_dns
| where rrtype="TXT"
| stats count by id.orig_h, query
| where count > 10
```

3. **HTTP or HTTPS POST requests with large payloads (potential exfiltration)**

```spl
index=bro sourcetype=corelight_http method=POST
| stats avg(resp_body_len) as avg_body_len by id.orig_h, uri
| where avg_body_len > 100000
```

4. **Unusual user agents in HTTP(S) traffic (may indicate C2 or exfil tools)**

```spl
index=bro sourcetype=corelight_http
| stats count by user_agent
| where count < 5
```

5. **Outbound connections to rare or suspicious IPs/domains with data transfers**

```spl
index=bro sourcetype=corelight_conn
| stats sum(orig_bytes) as total_out_bytes by id.orig_h, id.resp_h, dest_ip
| where total_out_bytes > 1000000
```

6. **SMB file transfers with large file sizes (potential data exfiltration via SMB)**

```spl
index=bro sourcetype=corelight_smb_files
| stats sum(fsize) as total_size by id.orig_h, id.resp_h
| where total_size > 100000000
```

7. **TLS sessions with uncommon JA3/JA3S fingerprints combined with large data transfer**

```spl
index=bro sourcetype=corelight_ssl
| stats sum(orig_bytes) as total_bytes by ja3, ja3s
| where total_bytes > 1000000
```

8. **HTTP requests to suspicious or uncommon domains (potential exfil sites)**

```spl
index=bro sourcetype=corelight_http
| stats count by uri_host
| where count < 5
```
</details>