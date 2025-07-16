<details><summary>T1082 – System Information Discovery</summary>

<br>

1. RPC or DCE-RPC connections to TCP/135 (often used for host information gathering)

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
```

2. SMB share enumeration of system/admin shares

```spl
index=bro sourcetype=corelight_smb
| where smb_cmd="SMB::TREE_CONNECT" AND path IN ("IPC$","ADMIN$","C$")
| stats count by id.orig_h, id.resp_h, path
```

3. Probing behavior: multiple short SMB sessions across hosts

```spl
index=bro sourcetype=corelight_conn
| where service="smb" AND duration < 5
| stats dc(id.resp_h) as unique_targets by id.orig_h
| where unique_targets > 5
```

4. Kerberos AS-REQ and TGS-REQ probes (domain & user discovery)

```spl
index=bro sourcetype=corelight_kerberos
| stats count by id.orig_h, request_type, client
| where count > 5
```

5. NTLM authentication attempts without prior SMB activity (possible discovery tool)

```spl
index=bro sourcetype=corelight_ntlm
| stats count by id.orig_h, id.resp_h, username
| where count > 5
```

6. LDAP enumeration (common in domain discovery)

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p IN (389, 636)
| stats count by id.orig_h, id.resp_h, id.resp_p
| where count > 10
```

7. DNS lookups to internal domains (hostname/IP discovery)

```spl
index=bro sourcetype=corelight_dns
| where query IN ("*.local", "*.corp", "*.domain", "*.internal")
| stats count by id.orig_h, query
| where count > 5
```

8. Repeated HTTP requests to `/hostname`, `/version`, or `/api/info` endpoints

```spl
index=bro sourcetype=corelight_http
| search uri IN ("/hostname", "/version", "/api/info", "/systeminfo")
| stats count by id.orig_h, uri
```

</details>