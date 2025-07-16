<details><summary>T1136 – Create Account</summary>

<br>

1. **Kerberos AS-REQs for never-before-seen usernames (possible new domain accounts)**

```spl
index=bro sourcetype=corelight_kerberos request_type="AS_REQ"
| stats count by client, id.orig_h
| where count > 3
```

2. **NTLM authentications from new usernames (sudden presence of new accounts)**

```spl
index=bro sourcetype=corelight_ntlm
| stats earliest(_time) as first_seen by username
| where first_seen >= relative_time(now(), "-1d@d")
```

3. **LDAP (389/636) access with repeated writes (may indicate account creation attempts)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p IN (389, 636) AND proto="tcp"
| stats count by id.orig_h, id.resp_h
| where count > 10
```

4. **SMB session initiations to domain controllers (may suggest account management tooling)**

```spl
index=bro sourcetype=corelight_smb
| search path IN ("NETLOGON", "SYSVOL")
| stats count by id.orig_h, id.resp_h
```

5. **RPC/DCOM connections over TCP/135 to domain controllers or admin hosts (account creation via admin tools)**

```spl
index=bro sourcetype=corelight_conn
| where id.resp_p=135 AND proto="tcp"
| stats count by id.orig_h, id.resp_h
```

6. **HTTP POST requests to web admin panels (e.g., `/adduser`, `/createAccount`)**

```spl
index=bro sourcetype=corelight_http method=POST
| regex uri=".*(adduser|createAccount|new_user|signup).*"
| stats count by id.orig_h, uri
```

7. **Sudden spike in authentications from a previously unseen username**

```spl
index=bro sourcetype=corelight_ntlm OR sourcetype=corelight_kerberos
| stats count by username, id.orig_h
| where count > 10
```

8. **Access to known administrative interfaces (e.g., `/admin`, `/manage/users`) via HTTP**

```spl
index=bro sourcetype=corelight_http
| regex uri=".*(/admin|/manage/users|/user/add).*"
| stats count by id.orig_h, uri
```

</details>

<details><summary>T1505.003 – Server Software Component: Web Shell</summary>

<br>

1. **HTTP POST to web-accessible script files** (`.php`, `.asp`, `.jsp`, `.aspx`)

```spl
index=bro sourcetype=corelight_http method=POST
| where uri IN ("*.php", "*.asp", "*.jsp", "*.aspx")
| stats count by id.orig_h, id.resp_h, uri, user_agent
```

2. **Unusual user-agents or suspicious POSTs to static file names**

```spl
index=bro sourcetype=corelight_http method=POST
| where uri IN ("/shell.php", "/cmd.jsp", "/upload.aspx", "/backdoor.asp")
| stats count by id.orig_h, uri, user_agent
```

3. **Increased frequency of POST requests to the same script endpoint**

```spl
index=bro sourcetype=corelight_http method=POST
| stats count by id.orig_h, uri
| where count > 10
```

4. **Suspicious SMB uploads of web-accessible script files** (indicative of shell placement)

```spl
index=bro sourcetype=corelight_smb_files
| where filename IN ("*.php", "*.asp", "*.aspx", "*.jsp")
| stats count by id.orig_h, id.resp_h, filename
```

5. **SMB writes to common web server directories** (e.g., `/inetpub`, `/www`, `/htdocs`)

```spl
index=bro sourcetype=corelight_smb_files
| where path IN ("*/inetpub/*", "*/www/*", "*/htdocs/*")
| stats count by id.orig_h, path
```

6. **Web requests with suspicious query parameters often used in shells**

```spl
index=bro sourcetype=corelight_http
| regex uri=".*(cmd|exec|shell|upload|eval|assert).*="
| stats count by id.orig_h, uri
```

7. **File uploads followed by HTTP GET from different origin (test or execution)**

```spl
index=bro sourcetype=corelight_http
| stats earliest(_time) as first_seen, latest(_time) as last_seen by id.orig_h, uri
| where last_seen - first_seen < 300
```

8. **HTTPS or HTTP traffic to IP addresses instead of domains (may indicate attacker access to shell)**

```spl
index=bro sourcetype=corelight_http
| where uri_domain = ""
| stats count by id.orig_h, id.resp_h, uri
```

</details>
