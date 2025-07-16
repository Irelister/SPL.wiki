Here are all relevant **SPL queries for T1505.003 – Server Software Component: Web Shell**, formatted for Splunk using **Bro/Zeek/Corelight logs**. This technique involves adversaries placing web shells on vulnerable web servers, often via file upload, remote admin interface, or exploiting vulnerabilities.

---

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

---

These queries help detect **web shell deployment and interaction**, which commonly follow initial access or exploitation. They work best when paired with:

* Known-good server path baselines
* Web request frequency analysis
* File integrity monitoring

Let me know if you'd like this converted into a **Splunk dashboard**, **alerting rules**, or integrated with other MITRE detections.
