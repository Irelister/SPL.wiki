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

<details><summary>T1069.001 – Permission Groups Discovery: Local Groups</summary>

<br>

1. SMB connections to admin shares (suggests probing for administrative access)

```spl
index=bro sourcetype=corelight_smb
| where path IN ("ADMIN$", "C$", "IPC$")
| stats count by id.orig_h, id.resp_h, path
```

2. NTLM authentication attempts where domain and local usernames differ (possible enumeration)

```spl
index=bro sourcetype=corelight_ntlm
| eval user_type=if(match(username,"^.*\\.*$"),"domain","local")
| stats count by id.orig_h, user_type, username
```

3. Kerberos TGS-REQs for host-based services (e.g., `cifs/hostname`) that imply group membership checks

```spl
index=bro sourcetype=corelight_kerberos
| where request_type="TGS_REQ" AND service IN ("cifs", "host", "rpcss")
| stats count by id.orig_h, service, client
```

4. LDAP (TCP 389 or 636) connections to multiple internal hosts — could be scanning for user/group info

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p IN (389, 636)
| stats dc(id.resp_h) as ldap_targets by id.orig_h
| where ldap_targets > 3
```

5. Repeated SMB connections with quick disconnects (suggests group or rights probing)

```spl
index=bro sourcetype=corelight_conn
| where service="smb" AND duration < 3
| stats dc(id.resp_h) as targets by id.orig_h
| where targets > 5
```

6. DNS lookups for AD-related or internal group enumeration names

```spl
index=bro sourcetype=corelight_dns
| where query IN ("_ldap._tcp.*", "_kerberos._tcp.*", "ad.domain.local", "domaincontroller")
| stats count by orig_h, query
```

7. Authentication attempts against services typically used for group membership checks (e.g., RPC/135)

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
```

8. SMB file access to known group-related configuration or policy files

```spl
index=bro sourcetype=corelight_smb_files
| search filename IN ("groups.xml", "group_policy", "GroupMembership.log")
| stats count by id.orig_h, filename
```

</details>

Here are all relevant **SPL queries for T1069.002 – Permission Groups Discovery: Domain Groups**, formatted in a clean `<details>` block and based on **Bro/Zeek/Corelight** logs. This technique involves an adversary querying domain-level group memberships — often via LDAP, Kerberos, or RPC — to understand user privileges and roles in the domain.

---

<details><summary>T1069.002 – Permission Groups Discovery: Domain Groups</summary>

<br>

1. LDAP connections to domain controllers (group enumeration)

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p IN (389, 636)
| stats dc(id.resp_h) as ldap_hosts by id.orig_h
| where ldap_hosts > 1
```

2. Kerberos TGS-REQ for `ldap/` or `krbtgt` services — often used to query AD group info

```spl
index=bro sourcetype=corelight_kerberos
| where request_type="TGS_REQ" AND service IN ("ldap", "krbtgt")
| stats count by id.orig_h, client, service
```

3. AS-REQ or TGS-REQs from unusual clients or service principals (group lookup tooling)

```spl
index=bro sourcetype=corelight_kerberos
| stats count by id.orig_h, request_type, client, service
| where count > 5
```

4. DNS queries for AD-related service discovery (common during domain group enumeration)

```spl
index=bro sourcetype=corelight_dns
| where query IN ("_ldap._tcp.dc._msdcs.*", "_kerberos._tcp.*", "_gc._tcp.*")
| stats count by orig_h, query
```

5. SMB connections to `NETLOGON` or `SYSVOL` shares (access to domain group policy data)

```spl
index=bro sourcetype=corelight_smb
| where path IN ("SYSVOL", "NETLOGON")
| stats count by id.orig_h, id.resp_h, path
```

6. NTLM authentications to multiple domain controllers — could indicate scripted group queries

```spl
index=bro sourcetype=corelight_ntlm
| stats dc(id.resp_h) as dc_count by id.orig_h
| where dc_count > 2
```

7. HTTP-based queries to domain controller APIs (some AD web interfaces expose group info)

```spl
index=bro sourcetype=corelight_http
| search uri IN ("/adws/", "/group", "/memberof", "/users", "/DirectoryService")
| stats count by id.orig_h, uri
```

8. RPC/135 connections to domain controllers (remote enumeration via WMI/DCOM)

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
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