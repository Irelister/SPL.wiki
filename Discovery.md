<details><summary>T1033 – System Owner/User Discovery</summary>

<br>

1. SMB sessions that enumerate usernames via null or guest login

```spl
index=bro sourcetype=corelight_smb
| where user IN ("-", "GUEST", "ANONYMOUS")
| stats count by id.orig_h, id.resp_h, user
```

2. NTLM authentication attempts without corresponding SMB file activity (suggests probing)

```spl
index=bro sourcetype=corelight_ntlm
| stats count by id.orig_h, id.resp_h, username
| where count > 5
```

3. Repeated Kerberos TGS-REQs for multiple usernames (Kerberoasting or discovery)

```spl
index=bro sourcetype=corelight_kerberos
| where request_type="TGS_REQ"
| stats dc(client) as distinct_users by id.orig_h
| where distinct_users > 5
```

4. AS-REQ requests with invalid usernames (user guessing)

```spl
index=bro sourcetype=corelight_kerberos
| where request_type="AS_REQ" AND error_msg != ""
| stats count by id.orig_h, client, error_msg
| where count > 5
```

5. LDAP queries that include user or account object classes

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=389 OR id.resp_p=636
| stats count by id.orig_h, id.resp_h
```

6. HTTP requests to `/users`, `/account`, `/login`, `/whoami`, etc.

```spl
index=bro sourcetype=corelight_http
| search uri IN ("/users", "/account", "/whoami", "/identity", "/api/users", "/me")
| stats count by id.orig_h, uri
```

7. Repeated short SMB sessions across multiple hosts (probing for users/logins)

```spl
index=bro sourcetype=corelight_conn
| where service="smb" AND duration < 3
| stats dc(id.resp_h) as hosts_touched by id.orig_h
| where hosts_touched > 5
```

8. DNS queries for known user-related subdomains or directory services

```spl
index=bro sourcetype=corelight_dns
| where query IN ("_ldap._tcp.dc._msdcs.*", "_kerberos._tcp.*")
| stats count by orig_h, query
```

</details>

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