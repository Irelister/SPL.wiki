<details><summary>T1047 – Windows Management Instrumentation (WMI)</summary>

<br>

1. **DCOM/RPC connections over TCP/135 (common WMI channel)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
```

2. **Short-duration RPC sessions to multiple hosts (typical of WMI reconnaissance/enumeration)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND duration < 5
| stats dc(id.resp_h) as targets by id.orig_h
| where targets > 5
```

3. **WMI-like behavior from non-admin subnets or unusual source hosts**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
| where NOT cidrmatch("192.168.0.0/24", id.orig_h)
```

4. **Kerberos TGS-REQ for `host/`, `rpcss/`, or `WMI` service names**

```spl
index=bro sourcetype=corelight_kerberos
| where request_type="TGS_REQ" AND service IN ("host", "rpcss", "WMI")
| stats count by id.orig_h, client, service
```

5. **NTLM authentication to RPC/135 (indicates remote Windows admin tooling)**

```spl
index=bro sourcetype=corelight_ntlm
| join id.orig_h, id.resp_h [ search index=bro sourcetype=corelight_conn id.resp_p=135 ]
| stats count by id.orig_h, id.resp_h, username
```

6. **Frequent DCOM connections in a short time window (automation or lateral movement via WMI)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135
| bucket _time span=5m
| stats count by id.orig_h, _time
| where count > 10
```

7. **Suspicious SMB access to `admin$` prior to or following RPC traffic (typical of WMI lateral movement)**

```spl
index=bro sourcetype=corelight_smb
| where path="ADMIN$"
| stats count by id.orig_h, id.resp_h
```

8. **RPC/135 with small payloads (suggests command execution via WMI, not file copy)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND orig_bytes < 2000 AND resp_bytes < 2000
| stats count by id.orig_h, id.resp_h
```
</details>