<details><summary>T1564 – Hide Artifacts</summary>

<br>

1. **Steganography-like behavior: file downloads with media types but suspicious sizes**

```spl
index=bro sourcetype=corelight_http
| where uri IN ("*.jpg", "*.png", "*.gif", "*.bmp", "*.mp3", "*.mp4")
| stats avg(resp_body_len) as avg_size, count by uri
| where avg_size > 5000000  // unusually large for media
```

2. **High-entropy file uploads or downloads (indicates possible data hiding/encryption)**

```spl
index=bro sourcetype=corelight_files
| where entropy > 7.5
| stats count by fuid, source, mime_type, filename
```

3. **HTTP requests to static images with parameters (suspicious use of cover files)**

```spl
index=bro sourcetype=corelight_http
| regex uri=".*\.(jpg|png|bmp)\?.*"
| stats count by id.orig_h, uri
```

4. **SMB file writes of hidden or suspicious filenames (e.g., starting with `.` or reserved names)**

```spl
index=bro sourcetype=corelight_smb_files
| regex filename="^\..*|.*com\d{3}\.sys|.*ntuser.*"
| stats count by id.orig_h, id.resp_h, filename
```

5. **Access to files with alternate data streams (Windows-specific artifact hiding)**

```spl
index=bro sourcetype=corelight_smb_files
| search filename="*:*"
| stats count by id.orig_h, id.resp_h, filename
```

6. **Files transferred to hidden directories (`$Recycle.Bin`, `System Volume Information`, etc.)**

```spl
index=bro sourcetype=corelight_smb_files
| regex path=".*(\\\$Recycle\.Bin\\|\\System Volume Information\\|\\\.shadow\\).*"
| stats count by id.orig_h, path
```

7. **DNS tunneling for covert communication (data hiding via DNS)**

```spl
index=bro sourcetype=corelight_dns
| where strlen(query) > 50 AND query matches "[a-zA-Z0-9]{20,}"
| stats count by id.orig_h, query
```

8. **TLS connections with uncommon JA3/JA3S hashes (used to hide identity or toolset)**

```spl
index=bro sourcetype=corelight_ssl
| stats count by ja3, ja3s
| where count < 5
```
</details>
