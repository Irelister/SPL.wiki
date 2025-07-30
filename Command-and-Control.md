The adversary is trying to communicate with compromised systems to control them.

Command and Control consists of techniques that adversaries may use to communicate with systems under their control within a victim network. Adversaries commonly attempt to mimic normal, expected traffic to avoid detection. There are many ways an adversary can establish command and control with various levels of stealth depending on the victim’s network structure and defenses.

[Command and Control MITRE Page](https://attack.mitre.org/tactics/TA0011)

<details><summary>T1071 - Application Layer Protocol</summary>

>[T1071 MITRE Page](https://attack.mitre.org/techniques/T1071)
>
><details><summary>Description</summary>
>
> Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
> 
> Adversaries may utilize many different protocols, including those used for web browsing, transferring files, electronic mail, DNS, or publishing/subscribing. For connections that occur internally within an enclave (such as those between a proxy or pivot node and other nodes), commonly used protocols are SMB, SSH, or RDP.(Citation: Mandiant APT29 Eye Spy Email Nov 22) 
></details>
>
><details><summary>Detection</summary>
>
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol standards regarding syntax, structure, or any other variable adversaries could leverage to conceal data.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Unusual HTTP Traffic Patterns
>index=bro sourcetype=corelight_http 
| stats count by src_ip, uri_path, user_agent 
| where count > 100
>
># Detect Suspicious DNS Query Activity
>index=bro sourcetype=corelight_dns 
| stats count by query, src_ip 
| where count > 200
>
># Detect Malicious SSL/TLS Connections
>index=bro sourcetype=corelight_ssl 
| stats count by ja3, subject 
| where count < 10
>
>```
></details>

><details><summary><strong>T1071.004 - Application Layer Protocol: DNS</strong></summary>
>
><br>
>
>>[T1071.004 MITRE Page](https://attack.mitre.org/techniques/T1071/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may communicate using the Domain Name System (DNS) application layer protocol to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
>> 
>> The DNS protocol serves an administrative function in computer networking and thus may be very common in environments. DNS traffic may also be allowed even before network authentication is completed. DNS packets contain many fields and headers in which data can be concealed. Often known as DNS tunneling, adversaries may abuse DNS to communicate with systems under their control within a victim network while also mimicking normal, expected traffic.(Citation: PAN DNS Tunneling)(Citation: Medium DnsTunneling) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol standards regarding syntax, structure, or any other variable adversaries could leverage to conceal data.(Citation: University of Birmingham C2)
>> 
>> Monitor for DNS traffic to/from known-bad or suspicious domains.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect DNS Protocol for C2
>>index=bro sourcetype=corelight_dns 
| stats count by src_ip, query 
| where count > 100
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1071.002 - Application Layer Protocol: File Transfer Protocols</strong></summary>
>
><br>
>
>>[T1071.002 MITRE Page](https://attack.mitre.org/techniques/T1071/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may communicate using application layer protocols associated with transferring files to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
>> 
>> Protocols such as SMB(Citation: US-CERT TA18-074A), FTP(Citation: ESET Machete July 2019), FTPS, and TFTP that transfer files may be very common in environments.  Packets produced from these protocols may have many fields and headers in which data can be concealed. Data could also be concealed within the transferred files. An adversary may abuse these protocols to communicate with systems under their control within a victim network while also mimicking normal, expected traffic. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect File Transfer Protocols (FTP/SFTP)
>>index=bro sourcetype=corelight_ftp OR sourcetype=corelight_sftp 
| stats count by src_ip, dest_ip
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1071.003 - Application Layer Protocol: Mail Protocols</strong></summary>
>
><br>
>
>>[T1071.003 MITRE Page](https://attack.mitre.org/techniques/T1071/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may communicate using application layer protocols associated with electronic mail delivery to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
>> 
>> Protocols such as SMTP/S, POP3/S, and IMAP that carry electronic mail may be very common in environments.  Packets produced from these protocols may have many fields and headers in which data can be concealed. Data could also be concealed within the email messages themselves. An adversary may abuse these protocols to communicate with systems under their control within a victim network while also mimicking normal, expected traffic.(Citation: FireEye APT28) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol standards regarding syntax, structure, or any other variable adversaries could leverage to conceal data.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Mail Protocols (SMTP/IMAP/POP3)
>>index=bro sourcetype=corelight_smtp OR sourcetype=corelight_imap OR sourcetype=corelight_pop3 
| stats count by src_ip, dest_ip
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1071.005 - Application Layer Protocol: Publish/Subscribe Protocols</strong></summary>
>
><br>
>
>>[T1071.005 MITRE Page](https://attack.mitre.org/techniques/T1071/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may communicate using publish/subscribe (pub/sub) application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
>> 
>> Protocols such as <code>MQTT</code>, <code>XMPP</code>, <code>AMQP</code>, and <code>STOMP</code> use a publish/subscribe design, with message distribution managed by a centralized broker.(Citation: wailing crab sub/pub)(Citation: Mandiant APT1 Appendix) Publishers categorize their messages by topics, while subscribers receive messages according to their subscribed topics.(Citation: wailing crab sub/pub) An adversary may abuse publish/subscribe protocols to communicate with systems under their control from behind a message broker while also mimicking normal, expected traffic.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1071.001 - Application Layer Protocol: Web Protocols</strong></summary>
>
><br>
>
>>[T1071.001 MITRE Page](https://attack.mitre.org/techniques/T1071/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. 
>> 
>> Protocols such as HTTP/S(Citation: CrowdStrike Putter Panda) and WebSocket(Citation: Brazking-Websockets) that carry web traffic may be very common in environments. HTTP/S packets have many fields and headers in which data can be concealed. An adversary may abuse these protocols to communicate with systems under their control within a victim network while also mimicking normal, expected traffic. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol standards regarding syntax, structure, or any other variable adversaries could leverage to conceal data.(Citation: University of Birmingham C2)
>> 
>> Monitor for web traffic to/from known-bad or suspicious domains. 
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Web Protocols (HTTP/HTTPS) for C2
>>index=bro sourcetype=corelight_http OR sourcetype=corelight_ssl 
| stats count by src_ip, dest_ip, uri
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1092 - Communication Through Removable Media</summary>

>[T1092 MITRE Page](https://attack.mitre.org/techniques/T1092)
>
><details><summary>Description</summary>
>
> Adversaries can perform command and control between compromised hosts on potentially disconnected networks using removable media to transfer commands from system to system.(Citation: ESET Sednit USBStealer 2014) Both systems would need to be compromised, with the likelihood that an Internet-connected system was compromised first and the second through lateral movement by [Replication Through Removable Media](https://attack.mitre.org/techniques/T1091). Commands and files would be relayed from the disconnected system to the Internet-connected system to which the adversary has direct access.
></details>
>
><details><summary>Detection</summary>
>
> Monitor file access on removable media. Detect processes that execute when removable media is mounted.
></details>
>
><details><summary>Data Sources</summary>
>
>- Drive: Drive Access
>-  Drive: Drive Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect SMB File Transfers to External Devices
>index=bro sourcetype=corelight_smb_files | stats count by id.orig_h, id.resp_h, filename, action, mime_type | where action="SMB::WRITE" OR action="SMB::CREATE"
>
># Detect File Access on Mounted USB Storage
>index=bro sourcetype=corelight_files | search fuid=* | where like(filenames, "/mnt/usb%") OR like(filenames, "E:\\%") | stats count by src_ip, filename, mime_type, seen_bytes
>
># Detect USB Enumeration via SMB or NetBIOS
>index=bro sourcetype=corelight_smb_mapping OR sourcetype=corelight_smb_files | where share_name="USB" OR like(share_name, "%removable%") | stats count by id.orig_h, share_name, path
>
># Detect Repeated File Transfers to Same Host via SMB
>index=bro sourcetype=corelight_smb_files | where action="SMB::WRITE" | stats count by id.orig_h, id.resp_h, filename | where count > 10
>
># Detect File Transfer with Air-Gapped Host
>index=bro sourcetype=corelight_smb_files | stats count as smb_count by id.resp_h | join id.resp_h [ search index=bro NOT sourcetype=corelight_smb_files | stats count as other_count by id.resp_h ] | where smb_count > 0 AND isnull(other_count)
>
>```
></details>

---

</details>

<details><summary>T1659 - Content Injection</summary>

>[T1659 MITRE Page](https://attack.mitre.org/techniques/T1659)
>
><details><summary>Description</summary>
>
> Adversaries may gain access and continuously communicate with victims by injecting malicious content into systems through online network traffic. Rather than luring victims to malicious payloads hosted on a compromised website (i.e., [Drive-by Target](https://attack.mitre.org/techniques/T1608/004) followed by [Drive-by Compromise](https://attack.mitre.org/techniques/T1189)), adversaries may initially access victims through compromised data-transfer channels where they can manipulate traffic and/or inject their own content. These compromised online network channels may also be used to deliver additional payloads (i.e., [Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105)) and other data to already compromised systems.(Citation: ESET MoustachedBouncer)
> 
> Adversaries may inject content to victim systems in various ways, including:
> 
> * From the middle, where the adversary is in-between legitimate online client-server communications (**Note:** this is similar but distinct from [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557), which describes AiTM activity solely within an enterprise environment) (Citation: Kaspersky Encyclopedia MiTM)
> * From the side, where malicious content is injected and races to the client as a fake response to requests of a legitimate online server (Citation: Kaspersky ManOnTheSide)
> 
> Content injection is often the result of compromised upstream communication channels, for example at the level of an internet service provider (ISP) as is the case with "lawful interception."(Citation: Kaspersky ManOnTheSide)(Citation: ESET MoustachedBouncer)(Citation: EFF China GitHub Attack)
></details>
>
><details><summary>Detection</summary>
>
> None
></details>
>
><details><summary>Data Sources</summary>
>
>- File: File Creation
>-  Network Traffic: Network Traffic Content
>-  Process: Process Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect AWS S3 Object Enumeration via HTTP
>index=bro sourcetype=corelight_http | where like(host, "%.s3.amazonaws.com") OR like(uri, "%s3%") | where method IN ("GET", "HEAD", "PUT") | search uri="*?list-type=*" OR uri="*?prefix=*" | stats count by src_ip, host, uri, method, user_agent
>
># Detect Google Cloud Storage Enumeration
>index=bro sourcetype=corelight_http | where like(host, "storage.googleapis.com") OR like(uri, "/storage/v1/b/") | search uri="*?alt=json*" OR uri="*?projection=full*" | stats count by src_ip, host, uri, method, user_agent
>
># Detect Azure Blob Storage Enumeration
>index=bro sourcetype=corelight_http | where like(host, "%.blob.core.windows.net") | search uri="*restype=container*" AND uri="*comp=list*" | stats count by src_ip, host, uri, method
>
># Detect Repeated 403/404 Responses from Cloud Storage
>index=bro sourcetype=corelight_http | where like(host, "%.s3.amazonaws.com") OR like(host, "storage.googleapis.com") OR like(host, "%.blob.core.windows.net") | where status_code IN (403, 404) | stats count by src_ip, host, uri, status_code | where count > 10
>
># Detect Programmatic Access via Suspicious User-Agents
>index=bro sourcetype=corelight_http | where like(host, "%.s3.amazonaws.com") OR like(host, "%.blob.core.windows.net") OR like(host, "storage.googleapis.com") | search user_agent!="aws-sdk" AND user_agent!="Boto3" AND user_agent!="curl*" | stats count by src_ip, host, user_agent, uri
>
>```
></details>

---

</details>

<details><summary>T1132 - Data Encoding</summary>

>[T1132 MITRE Page](https://attack.mitre.org/techniques/T1132)
>
><details><summary>Description</summary>
>
> Adversaries may encode data to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system. Use of data encoding may adhere to existing protocol specifications and includes use of ASCII, Unicode, Base64, MIME, or other binary-to-text and character encoding systems.(Citation: Wikipedia Binary-to-text Encoding) (Citation: Wikipedia Character Encoding) Some data encoding systems may also result in data compression, such as gzip.
></details>
>
><details><summary>Detection</summary>
>
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used. (Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Base64 Encoded Data in HTTP Requests
>index=bro sourcetype=corelight_http 
| search body="*base64*" OR body="*=?*" 
| stats count by src_ip, uri_path
>
># Detect High Entropy Data in DNS Queries
>index=bro sourcetype=corelight_dns 
| eval entropy=entropy(query) 
| where entropy > 3.5 
| stats count by src_ip, query
>
>```
></details>

><details><summary><strong>T1132.002 - Data Encoding: Non-Standard Encoding</strong></summary>
>
><br>
>
>>[T1132.002 MITRE Page](https://attack.mitre.org/techniques/T1132/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may encode data with a non-standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a non-standard data encoding system that diverges from existing protocol specifications. Non-standard data encoding schemes may be based on or related to standard data encoding schemes, such as a modified Base64 encoding for the message body of an HTTP request.(Citation: Wikipedia Binary-to-text Encoding) (Citation: Wikipedia Character Encoding) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Hex Encoding
>>index=bro sourcetype=corelight_http 
| regex body="[0-9a-fA-F]{40,}" 
| stats count by src_ip
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1132.001 - Data Encoding: Standard Encoding</strong></summary>
>
><br>
>
>>[T1132.001 MITRE Page](https://attack.mitre.org/techniques/T1132/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may encode data with a standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system that adheres to existing protocol specifications. Common data encoding schemes include ASCII, Unicode, hexadecimal, Base64, and MIME.(Citation: Wikipedia Binary-to-text Encoding)(Citation: Wikipedia Character Encoding) Some data encoding systems may also result in data compression, such as gzip.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Base64 Encoding
>>index=bro (sourcetype=corelight_http OR sourcetype=corelight_dns) 
| search body="*base64*" OR query="*base64*" 
| stats count by src_ip
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1001 - Data Obfuscation</summary>

>[T1001 MITRE Page](https://attack.mitre.org/techniques/T1001)
>
><details><summary>Description</summary>
>
> Adversaries may obfuscate command and control traffic to make it more difficult to detect.(Citation: Bitdefender FunnyDream Campaign November 2020) Command and control (C2) communications are hidden (but not necessarily encrypted) in an attempt to make the content more difficult to discover or decipher and to make the communication less conspicuous and hide commands from being seen. This encompasses many methods, such as adding junk data to protocol traffic, using steganography, or impersonating legitimate protocols. 
></details>
>
><details><summary>Detection</summary>
>
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used. (Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Base64 or Hex Encoded Data in HTTP URIs
>index=bro sourcetype=corelight_http | eval uri_len = len(uri) | where uri_len > 100 | rex field=uri "(?<encoded>[A-Za-z0-9+/]{40,}={0,2})" | where isnotnull(encoded) | stats count by src_ip, uri, host, user_agent
>
># Detect Oversized HTTP POST Requests
>index=bro sourcetype=corelight_http method=POST | stats avg(request_body_len) as avg_len by src_ip, uri | where avg_len > 100000 | sort - avg_len
>
># Detect File Transfers with Encoded or Compressed MIME Types
>index=bro sourcetype=corelight_files | where mime_type IN ("application/base64", "application/gzip", "application/octet-stream") | stats count by src_ip, filename, mime_type, seen_bytes
>
># Detect Use of SSL on Non-Standard Ports
>index=bro sourcetype=corelight_ssl | where id.resp_p != 443 | stats count by id.orig_h, id.resp_h, id.resp_p
>
># Detect HTTP Requests with Missing or Suspicious User-Agent
>index=bro sourcetype=corelight_http | where user_agent="-" OR len(user_agent) < 10 | stats count by src_ip, uri, user_agent, host
>
>```
></details>

><details><summary><strong>T1001.001 - Data Obfuscation: Junk Data</strong></summary>
>
><br>
>
>>[T1001.001 MITRE Page](https://attack.mitre.org/techniques/T1001/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may add junk data to protocols used for command and control to make detection more difficult.(Citation: FireEye SUNBURST Backdoor December 2020) By adding random or meaningless data to the protocols used for command and control, adversaries can prevent trivial methods for decoding, deciphering, or otherwise analyzing the traffic. Examples may include appending/prepending data with junk characters or writing junk characters between significant characters. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Excessively Large HTTP POSTs with Small Content
>>index=bro sourcetype=corelight_http method=POST | stats avg(request_body_len) as avg_len by src_ip, uri | where avg_len > 500000 | sort - avg_len
>>
>># Detect Unusual File Size in Uploads
>>index=bro sourcetype=corelight_files | where seen_bytes > 1000000 | search mime_type="application/octet-stream" | stats count by src_ip, filename, seen_bytes, mime_type
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1001.003 - Data Obfuscation: Protocol or Service Impersonation</strong></summary>
>
><br>
>
>>[T1001.003 MITRE Page](https://attack.mitre.org/techniques/T1001/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may impersonate legitimate protocols or web service traffic to disguise command and control activity and thwart analysis efforts. By impersonating legitimate protocols or web services, adversaries can make their command and control traffic blend in with legitimate network traffic.  
>> 
>> Adversaries may impersonate a fake SSL/TLS handshake to make it look like subsequent traffic is SSL/TLS encrypted, potentially interfering with some security tooling, or to make the traffic look like it is related with a trusted entity. 
>> 
>> Adversaries may also leverage legitimate protocols to impersonate expected web traffic or trusted services. For example, adversaries may manipulate HTTP headers, URI endpoints, SSL certificates, and transmitted data to disguise C2 communications or mimic legitimate services such as Gmail, Google Drive, and Yahoo Messenger.(Citation: ESET Okrum July 2019)(Citation: Malleable-C2-U42)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Non-Browser User Agents to Web Services
>>index=bro sourcetype=corelight_http | where like(host, "%facebook.com") OR like(host, "%github.com") | where user_agent NOT IN ("Mozilla*", "Chrome*", "Safari*") | stats count by src_ip, host, uri, user_agent
>>
>># Detect Suspicious SSL Certificate Subjects
>>index=bro sourcetype=corelight_ssl | search subject="*Microsoft*" OR subject="*Google*" | where issuer != "Google Trust Services" AND issuer != "Microsoft Corporation" | stats count by id.resp_h, subject, issuer
>>
>># Detect Use of HTTPS on Non-Standard Ports
>>index=bro sourcetype=corelight_ssl | where id.resp_p != 443 | stats count by id.orig_h, id.resp_h, id.resp_p
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1001.002 - Data Obfuscation: Steganography</strong></summary>
>
><br>
>
>>[T1001.002 MITRE Page](https://attack.mitre.org/techniques/T1001/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use steganographic techniques to hide command and control traffic to make detection efforts more difficult. Steganographic techniques can be used to hide data in digital messages that are transferred between systems. This hidden information can be used for command and control of compromised systems. In some cases, the passing of files embedded using steganography, such as image or document files, can be used for command and control. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Image Files with Suspicious Upload Patterns
>>index=bro sourcetype=corelight_files | where mime_type IN ("image/jpeg", "image/png") | where seen_bytes > 500000 | stats count by src_ip, filename, mime_type, seen_bytes
>>
>># Detect DNS Queries for Image-Hosting Domains
>>index=bro sourcetype=corelight_dns | where query IN ("i.imgur.com", "cdn.discordapp.com", "pastebin.com", "ibb.co") | stats count by src_ip, query
>>
>># Detect Unusual HTTP Downloads of Image Files
>>index=bro sourcetype=corelight_http | where like(uri, "%.jpg") OR like(uri, "%.png") | where len(user_agent) < 10 OR user_agent="-" | stats count by src_ip, uri, user_agent, status_code
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1568 - Dynamic Resolution</summary>

>[T1568 MITRE Page](https://attack.mitre.org/techniques/T1568)
>
><details><summary>Description</summary>
>
> Adversaries may dynamically establish connections to command and control infrastructure to evade common detections and remediations. This may be achieved by using malware that shares a common algorithm with the infrastructure the adversary uses to receive the malware's communications. These calculations can be used to dynamically adjust parameters such as the domain name, IP address, or port number the malware uses for command and control.
> 
> Adversaries may use dynamic resolution for the purpose of [Fallback Channels](https://attack.mitre.org/techniques/T1008). When contact is lost with the primary command and control server malware may employ dynamic resolution as a means to reestablishing command and control.(Citation: Talos CCleanup 2017)(Citation: FireEye POSHSPY April 2017)(Citation: ESET Sednit 2017 Activity)
></details>
>
><details><summary>Detection</summary>
>
> Detecting dynamically generated C2 can be challenging due to the number of different algorithms, constantly evolving malware families, and the increasing complexity of the algorithms. There are multiple approaches to detecting a pseudo-randomly generated domain name, including using frequency analysis, Markov chains, entropy, proportion of dictionary words, ratio of vowels to other characters, and more (Citation: Data Driven Security DGA). CDN domains may trigger these detections due to the format of their domain names. In addition to detecting algorithm generated domains based on the name, another more general approach for detecting a suspicious domain is to check for recently registered names or for rarely visited domains.
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Suspicious Dynamic DNS Usage
>index=bro sourcetype=corelight_dns | search query IN ("*.duckdns.org", "*.no-ip.com", "*.dyndns.org", "*.dynv6.net") | stats count by src_ip, query, resp_ip
>
>```
></details>

><details><summary><strong>T1568.003 - Dynamic Resolution: DNS Calculation</strong></summary>
>
><br>
>
>>[T1568.003 MITRE Page](https://attack.mitre.org/techniques/T1568/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may perform calculations on addresses returned in DNS results to determine which port and IP address to use for command and control, rather than relying on a predetermined port number or the actual returned IP address. A IP and/or port number calculation can be used to bypass egress filtering on a C2 channel.(Citation: Meyers Numbered Panda)
>> 
>> One implementation of [DNS Calculation](https://attack.mitre.org/techniques/T1568/003) is to take the first three octets of an IP address in a DNS response and use those values to calculate the port for command and control traffic.(Citation: Meyers Numbered Panda)(Citation: Moran 2014)(Citation: Rapid7G20Espionage)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Detection for this technique is difficult because it would require knowledge of the specific implementation of the port calculation algorithm. Detection may be possible by analyzing DNS records if the algorithm is known.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Predictable DNS Beaconing Intervals
>>index=bro sourcetype=corelight_dns | streamstats current=f last(_time) as last_time by src_ip, query | eval interval=_time - last_time | stats avg(interval) as avg_interval, stdev(interval) as stddev_interval by src_ip, query | where avg_interval > 10 AND stddev_interval < 5 | sort - avg_interval
>>
>># Detect Repetitive DNS Queries with Changing Subdomains
>>index=bro sourcetype=corelight_dns | eval base_domain=replace(query, "^[^.]+\.([^.]+\.[^.]+)$", "\1") | stats dc(query) as subdomain_variants by src_ip, base_domain | where subdomain_variants > 10 | sort - subdomain_variants
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1568.002 - Dynamic Resolution: Domain Generation Algorithms</strong></summary>
>
><br>
>
>>[T1568.002 MITRE Page](https://attack.mitre.org/techniques/T1568/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may make use of Domain Generation Algorithms (DGAs) to dynamically identify a destination domain for command and control traffic rather than relying on a list of static IP addresses or domains. This has the advantage of making it much harder for defenders to block, track, or take over the command and control channel, as there potentially could be thousands of domains that malware can check for instructions.(Citation: Cybereason Dissecting DGAs)(Citation: Cisco Umbrella DGA)(Citation: Unit 42 DGA Feb 2019)
>> 
>> DGAs can take the form of apparently random or “gibberish” strings (ex: istgmxdejdnxuyla.ru) when they construct domain names by generating each letter. Alternatively, some DGAs employ whole words as the unit by concatenating words together instead of letters (ex: cityjulydish.net). Many DGAs are time-based, generating a different domain for each time period (hourly, daily, monthly, etc). Others incorporate a seed value as well to make predicting future domains more difficult for defenders.(Citation: Cybereason Dissecting DGAs)(Citation: Cisco Umbrella DGA)(Citation: Talos CCleanup 2017)(Citation: Akamai DGA Mitigation)
>> 
>> Adversaries may use DGAs for the purpose of [Fallback Channels](https://attack.mitre.org/techniques/T1008). When contact is lost with the primary command and control server malware may employ a DGA as a means to reestablishing command and control.(Citation: Talos CCleanup 2017)(Citation: FireEye POSHSPY April 2017)(Citation: ESET Sednit 2017 Activity)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Detecting dynamically generated domains can be challenging due to the number of different DGA algorithms, constantly evolving malware families, and the increasing complexity of the algorithms. There is a myriad of approaches for detecting a pseudo-randomly generated domain name, including using frequency analysis, Markov chains, entropy, proportion of dictionary words, ratio of vowels to other characters, and more.(Citation: Data Driven Security DGA) CDN domains may trigger these detections due to the format of their domain names. In addition to detecting a DGA domain based on the name, another more general approach for detecting a suspicious domain is to check for recently registered names or for rarely visited domains.
>> 
>> Machine learning approaches to detecting DGA domains have been developed and have seen success in applications. One approach is to use N-Gram methods to determine a randomness score for strings used in the domain name. If the randomness score is high, and the domains are not whitelisted (CDN, etc), then it may be determined if a domain is related to a legitimate host or DGA.(Citation: Pace University Detecting DGA May 2017) Another approach is to use deep learning to classify domains as DGA-generated.(Citation: Elastic Predicting DGA)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect High Volume of Unique Failed DNS Queries
>>index=bro sourcetype=corelight_dns | where query !~ "^([a-z0-9-]+\.)+[a-z]{2,}$" | stats dc(query) as uniq_queries, count by src_ip | where uniq_queries > 100 AND count > 100 | sort - uniq_queries
>>
>># Detect DNS Queries with High Entropy
>>index=bro sourcetype=corelight_dns | eval subdomain=split(query, ".")[0] | eval entropy=length(subdomain)/ln(length(subdomain)) | where entropy > 3.5 | stats count by src_ip, query, entropy | sort - entropy
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1568.001 - Dynamic Resolution: Fast Flux DNS</strong></summary>
>
><br>
>
>>[T1568.001 MITRE Page](https://attack.mitre.org/techniques/T1568/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use Fast Flux DNS to hide a command and control channel behind an array of rapidly changing IP addresses linked to a single domain resolution. This technique uses a fully qualified domain name, with multiple IP addresses assigned to it which are swapped with high frequency, using a combination of round robin IP addressing and short Time-To-Live (TTL) for a DNS resource record.(Citation: MehtaFastFluxPt1)(Citation: MehtaFastFluxPt2)(Citation: Fast Flux - Welivesecurity)
>> 
>> The simplest, "single-flux" method, involves registering and de-registering an addresses as part of the DNS A (address) record list for a single DNS name. These registrations have a five-minute average lifespan, resulting in a constant shuffle of IP address resolution.(Citation: Fast Flux - Welivesecurity)
>> 
>> In contrast, the "double-flux" method registers and de-registers an address as part of the DNS Name Server record list for the DNS zone, providing additional resilience for the connection. With double-flux additional hosts can act as a proxy to the C2 host, further insulating the true source of the C2 channel.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> In general, detecting usage of fast flux DNS is difficult due to web traffic load balancing that services client requests quickly. In single flux cases only IP addresses change for static domain names. In double flux cases, nothing is static. Defenders such as domain registrars and service providers are likely in the best position for detection.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect High-Frequency DNS Responses with Changing IPs
>>index=bro sourcetype=corelight_dns | stats dc(resp_ip) as unique_ips, count by query | where unique_ips > 5 AND count > 10 | sort - unique_ips
>>
>># Detect DNS Responses with Very Low TTL Values
>>index=bro sourcetype=corelight_dns | where ttl < 60 | stats count by query, resp_ip, ttl | sort - count
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1573 - Encrypted Channel</summary>

>[T1573 MITRE Page](https://attack.mitre.org/techniques/T1573)
>
><details><summary>Description</summary>
>
> Adversaries may employ an encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Despite the use of a secure algorithm, these implementations may be vulnerable to reverse engineering if secret keys are encoded and/or generated within malware samples/configuration files.
></details>
>
><details><summary>Detection</summary>
>
> SSL/TLS inspection is one way of detecting command and control traffic within some encrypted communication channels.(Citation: SANS Decrypting SSL) SSL/TLS inspection does come with certain risks that should be considered before implementing to avoid potential security issues such as incomplete certificate validation.(Citation: SEI SSL Inspection Risks)
> 
> In general, analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect External Encrypted Connections to Non-Standard Ports
>index=bro sourcetype=corelight_ssl | where dest_port NOT IN (443, 8443) | stats count by src_ip, dest_ip, dest_port, ja3, subject
>
># Detect Unusual JA3 Fingerprints
>index=bro sourcetype=corelight_ssl | stats count by ja3 | where count < 10 | sort count
>
>```
></details>

><details><summary><strong>T1573.002 - Encrypted Channel: Asymmetric Cryptography</strong></summary>
>
><br>
>
>>[T1573.002 MITRE Page](https://attack.mitre.org/techniques/T1573/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Asymmetric cryptography, also known as public key cryptography, uses a keypair per party: one public that can be freely distributed, and one private. Due to how the keys are generated, the sender encrypts data with the receiver’s public key and the receiver decrypts the data with their private key. This ensures that only the intended recipient can read the encrypted data. Common public key encryption algorithms include RSA and ElGamal.
>> 
>> For efficiency, many protocols (including SSL/TLS) use symmetric cryptography once a connection is established, but use asymmetric cryptography to establish or transmit a key. As such, these protocols are classified as [Asymmetric Cryptography](https://attack.mitre.org/techniques/T1573/002).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> SSL/TLS inspection is one way of detecting command and control traffic within some encrypted communication channels.(Citation: SANS Decrypting SSL) SSL/TLS inspection does come with certain risks that should be considered before implementing to avoid potential security issues such as incomplete certificate validation.(Citation: SEI SSL Inspection Risks)
>> 
>> In general, analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect SSH Connections to Unusual External Hosts
>>index=bro sourcetype=corelight_ssh | where dest_port != 22 | stats count by src_ip, dest_ip, dest_port, server_host_key_alg
>>
>># Detect SSH Sessions with Abnormal Durations or Frequencies
>>index=bro sourcetype=corelight_ssh | stats count, avg(duration), max(duration) by src_ip, dest_ip | where count > 10 OR max(duration) > 3600
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1573.001 - Encrypted Channel: Symmetric Cryptography</strong></summary>
>
><br>
>
>>[T1573.001 MITRE Page](https://attack.mitre.org/techniques/T1573/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Symmetric encryption algorithms use the same key for plaintext encryption and ciphertext decryption. Common symmetric encryption algorithms include AES, DES, 3DES, Blowfish, and RC4.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> With symmetric encryption, it may be possible to obtain the algorithm and key from samples and use them to decode network traffic to detect malware communications signatures.
>> 
>> In general, analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Custom SSL/TLS Clients with Rare JA3
>>index=bro sourcetype=corelight_ssl | stats count by ja3, src_ip | where count < 5 | sort - count
>>
>># Detect Self-Signed Certificates or Unusual Certificate Subjects
>>index=bro sourcetype=corelight_ssl | where validation_status="self signed certificate" OR subject !~ "\.com$|\.org$|\.net$" | stats count by src_ip, subject, issuer, ja3
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1008 - Fallback Channels</summary>

>[T1008 MITRE Page](https://attack.mitre.org/techniques/T1008)
>
><details><summary>Description</summary>
>
> Adversaries may use fallback or alternate communication channels if the primary channel is compromised or inaccessible in order to maintain reliable command and control and to avoid data transfer thresholds.
></details>
>
><details><summary>Detection</summary>
>
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used. (Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Multiple C2 Channels from Same Source Host
>index=bro (sourcetype=corelight_ssl OR sourcetype=corelight_dns OR sourcetype=corelight_ssh) | stats values(sourcetype) as protocols, dc(sourcetype) as proto_count by src_ip | where proto_count > 1
>
># Detect DNS and SSL Communication to Same Host
>index=bro (sourcetype=corelight_dns OR sourcetype=corelight_ssl) | stats values(sourcetype) as types by src_ip, dest_ip | where mvcount(types) > 1
>
># Detect Repeated Connection Failures Followed by Alternate Protocol Use
>index=bro sourcetype=corelight_conn | stats values(proto) as protos, values(service) as services, count by src_ip, dest_ip | where mvcount(protos) > 1 AND mvcount(services) > 1
>
># Detect Pattern of Sequential Protocol Switching
>index=bro (sourcetype=corelight_ssl OR sourcetype=corelight_ssh OR sourcetype=corelight_http) | sort 0 src_ip _time | streamstats current=f last(sourcetype) as last_proto by src_ip | eval switched=if(sourcetype != last_proto, 1, 0) | stats sum(switched) as switches by src_ip | where switches > 2
>
>```
></details>

---

</details>

<details><summary>T1665 - Hide Infrastructure</summary>

>[T1665 MITRE Page](https://attack.mitre.org/techniques/T1665)
>
><details><summary>Description</summary>
>
> Adversaries may manipulate network traffic in order to hide and evade detection of their C2 infrastructure. This can be accomplished in various ways including by identifying and filtering traffic from defensive tools,(Citation: TA571) masking malicious domains to obfuscate the true destination from both automated scanning tools and security researchers,(Citation: Schema-abuse)(Citation: Facad1ng)(Citation: Browser-updates) and otherwise hiding malicious artifacts to delay discovery and prolong the effectiveness of adversary infrastructure that could otherwise be identified, blocked, or taken down entirely.
> 
> C2 networks may include the use of [Proxy](https://attack.mitre.org/techniques/T1090) or VPNs to disguise IP addresses, which can allow adversaries to blend in with normal network traffic and bypass conditional access policies or anti-abuse protections. For example, an adversary may use a virtual private cloud to spoof their IP address to closer align with a victim's IP address ranges. This may also bypass security measures relying on geolocation of the source IP address.(Citation: sysdig)(Citation: Orange Residential Proxies)
> 
> Adversaries may also attempt to filter network traffic in order to evade defensive tools in numerous ways, including blocking/redirecting common incident responder or security appliance user agents.(Citation: mod_rewrite)(Citation: SocGholish-update) Filtering traffic based on IP and geo-fencing may also avoid automated sandboxing or researcher activity (i.e., [Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497)).(Citation: TA571)(Citation: mod_rewrite)
> 
> Hiding C2 infrastructure may also be supported by [Resource Development](https://attack.mitre.org/tactics/TA0042) activities such as [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) and [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584). For example, using widely trusted hosting services or domains such as prominent URL shortening providers or marketing services for C2 networks may enable adversaries to present benign content that later redirects victims to malicious web pages or infrastructure once specific conditions are met.(Citation: StarBlizzard)(Citation: QR-cofense)
></details>
>
><details><summary>Detection</summary>
>
> None
></details>
>
><details><summary>Data Sources</summary>
>
>- Domain Name: Domain Registration
>-  Internet Scan: Response Content
>-  Internet Scan: Response Metadata
>-  Network Traffic: Network Traffic Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Command-Line File Deletion Activity
>index=bro sourcetype=corelight_process | search cmd_line="*del *" OR cmd_line="*rm *" OR cmd_line="*Remove-Item*" | stats count by host, user, cmd_line, parent_process, process_name
>
># Detect Deletion of Event Logs via Process Monitoring
>index=bro sourcetype=corelight_process | search cmd_line="*wevtutil cl*" OR cmd_line="*Clear-EventLog*" | stats count by host, user, cmd_line, parent_process
>
># Detect File Deletion of Security Artifacts (Logs, Tools)
>index=bro sourcetype=corelight_files | where action="deleted" AND (fuid LIKE "%log%" OR fuid LIKE "%dump%" OR fuid LIKE "%mimikatz%") | stats count by src_ip, filename, uid
>
># Detect Scheduled Tasks or Scripts That Remove Artifacts
>index=bro sourcetype=corelight_process | search cmd_line="*schtasks*" OR cmd_line="*at *" OR cmd_line="*cron*" | search cmd_line="*del *" OR cmd_line="*rm *" | stats count by host, cmd_line, user
>
>```
></details>

---

</details>

<details><summary>T1105 - Ingress Tool Transfer</summary>

>[T1105 MITRE Page](https://attack.mitre.org/techniques/T1105)
>
><details><summary>Description</summary>
>
> Adversaries may transfer tools or other files from an external system into a compromised environment. Tools or files may be copied from an external adversary-controlled system to the victim network through the command and control channel or through alternate protocols such as [ftp](https://attack.mitre.org/software/S0095). Once present, adversaries may also transfer/spread tools between victim devices within a compromised environment (i.e. [Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570)). 
> 
> On Windows, adversaries may use various utilities to download tools, such as `copy`, `finger`, [certutil](https://attack.mitre.org/software/S0160), and [PowerShell](https://attack.mitre.org/techniques/T1059/001) commands such as <code>IEX(New-Object Net.WebClient).downloadString()</code> and <code>Invoke-WebRequest</code>. On Linux and macOS systems, a variety of utilities also exist, such as `curl`, `scp`, `sftp`, `tftp`, `rsync`, `finger`, and `wget`.(Citation: t1105_lolbas)  A number of these tools, such as `wget`, `curl`, and `scp`, also exist on ESXi. After downloading a file, a threat actor may attempt to verify its integrity by checking its hash value (e.g., via `certutil -hashfile`).(Citation: Google Cloud Threat Intelligence COSCMICENERGY 2023)
> 
> Adversaries may also abuse installers and package managers, such as `yum` or `winget`, to download tools to victim hosts. Adversaries have also abused file application features, such as the Windows `search-ms` protocol handler, to deliver malicious files to victims through remote file searches invoked by [User Execution](https://attack.mitre.org/techniques/T1204) (typically after interacting with [Phishing](https://attack.mitre.org/techniques/T1566) lures).(Citation: T1105: Trellix_search-ms)
> 
> Files can also be transferred using various [Web Service](https://attack.mitre.org/techniques/T1102)s as well as native or otherwise present tools on the victim system.(Citation: PTSecurity Cobalt Dec 2016) In some cases, adversaries may be able to leverage services that sync between a web-based and an on-premises client, such as Dropbox or OneDrive, to transfer files onto victim systems. For example, by compromising a cloud account and logging into the service's web portal, an adversary may be able to trigger an automatic syncing process that transfers the file onto the victim's machine.(Citation: Dropbox Malware Sync)
></details>
>
><details><summary>Detection</summary>
>
> Monitor for file creation and files transferred into the network. Unusual processes with external network connections creating files on-system may be suspicious. Use of utilities, such as [ftp](https://attack.mitre.org/software/S0095), that does not normally occur may also be suspicious.
> 
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Specifically, for the finger utility on Windows and Linux systems, monitor command line or terminal execution for the finger command. Monitor network activity for TCP port 79, which is used by the finger utility, and Windows <code>netsh interface portproxy</code> modifications to well-known ports such as 80 and 443. Furthermore, monitor file system for the download/creation and execution of suspicious files, which may indicate adversary-downloaded payloads. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Command: Command Execution
>-  File: File Creation
>-  Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Large Inbound File Transfers Over HTTP
>index=bro sourcetype=corelight_http | where resp_mime_types != "text/html" AND resp_body_len > 1000000 | stats count, avg(resp_body_len), max(resp_body_len) by id.orig_h, id.resp_h, uri, resp_mime_types
>
># Detect Inbound PE or Executable Files via HTTP
>index=bro sourcetype=corelight_files | where mime_type="application/x-dosexec" AND direction="inbound" | stats count by src_ip, dest_ip, filename, mime_type
>
># Detect Inbound Transfers Using SMB Protocol
>index=bro sourcetype=corelight_smb_files | where action="read" AND fuid!="-" | stats count by id.orig_h, id.resp_h, name
>
># Detect External Downloads from Rare or Unknown User-Agents
>index=bro sourcetype=corelight_http | stats count by user_agent | where count < 5 | join type=inner user_agent [search index=bro sourcetype=corelight_http | where resp_body_len > 100000 | fields user_agent, id.orig_h, id.resp_h, uri]
>
># Detect Files with Unknown Hashes or Rare Fingerprints
>index=bro sourcetype=corelight_files | stats count by sha256, src_ip, dest_ip, filename | where count < 3
>
>```
></details>

---

</details>

<details><summary>T1104 - Multi-Stage Channels</summary>

>[T1104 MITRE Page](https://attack.mitre.org/techniques/T1104)
>
><details><summary>Description</summary>
>
> Adversaries may create multiple stages for command and control that are employed under different conditions or for certain functions. Use of multiple stages may obfuscate the command and control channel to make detection more difficult.
> 
> Remote access tools will call back to the first-stage command and control server for instructions. The first stage may have automated capabilities to collect basic host information, update tools, and upload additional files. A second remote access tool (RAT) could be uploaded at that point to redirect the host to the second-stage command and control server. The second stage will likely be more fully featured and allow the adversary to interact with the system through a reverse shell and additional RAT features.
> 
> The different stages will likely be hosted separately with no overlapping infrastructure. The loader may also have backup first-stage callbacks or [Fallback Channels](https://attack.mitre.org/techniques/T1008) in case the original first-stage communication path is discovered and blocked.
></details>
>
><details><summary>Detection</summary>
>
> Host data that can relate unknown or suspicious process activity using a network connection is important to supplement any existing indicators of compromise based on malware command and control signatures and infrastructure. Relating subsequent actions that may result from Discovery of the system and network information or Lateral Movement to the originating process may also yield useful data.
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Initial Small Payload Followed by Larger Transfer
>index=bro sourcetype=corelight_http | stats earliest(_time) as first_seen, latest(_time) as last_seen, values(resp_body_len) as body_sizes, values(uri) as uris by id.orig_h, id.resp_h | eval small=mvfilter(body_sizes < 5000), large=mvfilter(body_sizes > 1000000) | where mvcount(small) > 0 AND mvcount(large) > 0
>
># Detect C2 That Changes Protocols After Initial Beacon
>index=bro (sourcetype=corelight_dns OR sourcetype=corelight_ssl OR sourcetype=corelight_http) | stats values(sourcetype) as protocols by id.orig_h, id.resp_h | where mvcount(protocols) > 1
>
># Detect Downloads of Scripting Components Followed by Connections
>index=bro sourcetype=corelight_files | where filename LIKE "%.js" OR filename LIKE "%.vbs" OR filename LIKE "%.ps1" | stats values(dest_ip) as destinations by src_ip | join type=inner src_ip [search index=bro sourcetype=corelight_conn | stats values(dest_ip) as conn_dest by src_ip] | eval overlap=mvfilter(destinations=conn_dest) | where mvcount(overlap) > 0
>
># Detect Delay Between Small Request and Large Response
>index=bro sourcetype=corelight_http | sort 0 src_ip, dest_ip, _time | streamstats current=f last(resp_body_len) as last_size last(_time) as last_time by src_ip, dest_ip | eval time_diff=_time - last_time | where last_size < 1000 AND resp_body_len > 1000000 AND time_diff < 600
>
>```
></details>

---

</details>

<details><summary>T1095 - Non-Application Layer Protocol</summary>

>[T1095 MITRE Page](https://attack.mitre.org/techniques/T1095)
>
><details><summary>Description</summary>
>
> Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. The list of possible protocols is extensive.(Citation: Wikipedia OSI) Specific examples include use of network layer protocols, such as the Internet Control Message Protocol (ICMP), transport layer protocols, such as the User Datagram Protocol (UDP), session layer protocols, such as Socket Secure (SOCKS), as well as redirected/tunneled protocols, such as Serial over LAN (SOL).
> 
> ICMP communication between hosts is one example.(Citation: Cisco Synful Knock Evolution) Because ICMP is part of the Internet Protocol Suite, it is required to be implemented by all IP-compatible hosts.(Citation: Microsoft ICMP) However, it is not as commonly monitored as other Internet Protocols such as TCP or UDP and may be used by adversaries to hide communications.
> 
> In ESXi environments, adversaries may leverage the Virtual Machine Communication Interface (VMCI) for communication between guest virtual machines and the ESXi host. This traffic is similar to client-server communications on traditional network sockets but is localized to the physical machine running the ESXi host, meaning it does not traverse external networks (routers, switches). This results in communications that are invisible to external monitoring and standard networking tools like tcpdump, netstat, nmap, and Wireshark. By adding a VMCI backdoor to a compromised ESXi host, adversaries may persistently regain access from any guest VM to the compromised ESXi host’s backdoor, regardless of network segmentation or firewall rules in place.(Citation: Google Cloud Threat Intelligence VMWare ESXi Zero-Day 2023)
></details>
>
><details><summary>Detection</summary>
>
> Analyze network traffic for ICMP messages or other protocols that contain abnormal data or are not normally seen within or exiting the network.(Citation: Cisco Blog Legacy Device Attacks)
> 
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2) 
> 
> Monitor and investigate API calls to functions associated with enabling and/or utilizing alternative communication channels.
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Suspicious ICMP Communication Patterns
>index=bro sourcetype=corelight_icmp | stats count, values(icmp_type) as icmp_types by id.orig_h, id.resp_h | where count > 100 AND mvcount(icmp_types) > 1
>
># Detect TCP Traffic Over Non-Standard Ports
>index=bro sourcetype=corelight_conn | where proto="tcp" AND (id.resp_p=53 OR id.resp_p=123 OR id.resp_p=443) | stats count, avg(duration), values(service) by id.orig_h, id.resp_h, id.resp_p | where isnull(service) OR service="-"
>
># Detect DNS Tunneling via High Volume or Size
>index=bro sourcetype=corelight_dns | stats count, avg(length(query)) as avg_len, max(length(query)) as max_len by id.orig_h, query | where count > 100 OR avg_len > 50 OR max_len > 100
>
># Detect Abnormal Protocol Usage with No Associated Service
>index=bro sourcetype=corelight_conn | where service="-" AND (proto="udp" OR proto="tcp") | stats count by id.orig_h, id.resp_h, id.resp_p, proto
>
>```
></details>

---

</details>

<details><summary>T1571 - Non-Standard Port</summary>

>[T1571 MITRE Page](https://attack.mitre.org/techniques/T1571)
>
><details><summary>Description</summary>
>
> Adversaries may communicate using a protocol and port pairing that are typically not associated. For example, HTTPS over port 8088(Citation: Symantec Elfin Mar 2019) or port 587(Citation: Fortinet Agent Tesla April 2018) as opposed to the traditional port 443. Adversaries may make changes to the standard port used by a protocol to bypass filtering or muddle analysis/parsing of network data.
> 
> Adversaries may also make changes to victim systems to abuse non-standard ports. For example, Registry keys and other configuration settings can be used to modify protocol and port pairings.(Citation: change_rdp_port_conti)
></details>
>
><details><summary>Detection</summary>
>
> Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used. Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Encrypted Traffic on Non-Standard Ports
>index=bro sourcetype=corelight_ssl | where id.resp_p NOT IN (443, 8443, 993, 995) | stats count by id.orig_h, id.resp_h, id.resp_p, ja3, subject
>
># Detect SSH Connections on Non-Standard Ports
>index=bro sourcetype=corelight_ssh | where id.resp_p != 22 | stats count by id.orig_h, id.resp_h, id.resp_p, server_host_key_alg
>
># Detect HTTP Traffic on Uncommon Ports
>index=bro sourcetype=corelight_http | where id.resp_p NOT IN (80, 443, 8080, 8443) | stats count by id.orig_h, id.resp_h, id.resp_p, uri
>
># Detect High Volume Traffic to Rare Ports
>index=bro sourcetype=corelight_conn | stats count by id.orig_h, id.resp_p | where count > 1000 AND id.resp_p NOT IN (80, 443, 22, 53, 123, 8080, 8443)
>
>```
></details>

---

</details>

<details><summary>T1572 - Protocol Tunneling</summary>

>[T1572 MITRE Page](https://attack.mitre.org/techniques/T1572)
>
><details><summary>Description</summary>
>
> Adversaries may tunnel network communications to and from a victim system within a separate protocol to avoid detection/network filtering and/or enable access to otherwise unreachable systems. Tunneling involves explicitly encapsulating a protocol within another. This behavior may conceal malicious traffic by blending in with existing traffic and/or provide an outer layer of encryption (similar to a VPN). Tunneling could also enable routing of network packets that would otherwise not reach their intended destination, such as SMB, RDP, or other traffic that would be filtered by network appliances or not routed over the Internet. 
> 
> There are various means to encapsulate a protocol within another protocol. For example, adversaries may perform SSH tunneling (also known as SSH port forwarding), which involves forwarding arbitrary data over an encrypted SSH tunnel.(Citation: SSH Tunneling)(Citation: Sygnia Abyss Locker 2025) 
> 
> [Protocol Tunneling](https://attack.mitre.org/techniques/T1572) may also be abused by adversaries during [Dynamic Resolution](https://attack.mitre.org/techniques/T1568). Known as DNS over HTTPS (DoH), queries to resolve C2 infrastructure may be encapsulated within encrypted HTTPS packets.(Citation: BleepingComp Godlua JUL19) 
> 
> Adversaries may also leverage [Protocol Tunneling](https://attack.mitre.org/techniques/T1572) in conjunction with [Proxy](https://attack.mitre.org/techniques/T1090) and/or [Protocol or Service Impersonation](https://attack.mitre.org/techniques/T1001/003) to further conceal C2 communications and infrastructure. 
></details>
>
><details><summary>Detection</summary>
>
> Monitoring for systems listening and/or establishing external connections using ports/protocols commonly associated with tunneling, such as SSH (port 22). Also monitor for processes commonly associated with tunneling, such as Plink and the OpenSSH client. 
> 
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol standards regarding syntax, structure, or any other variable adversaries could leverage to conceal data.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect DNS Tunneling via High Volume or Large Queries
>index=bro sourcetype=corelight_dns | stats count, avg(len(query)) as avg_len, max(len(query)) as max_len by id.orig_h | where count > 500 OR avg_len > 50 OR max_len > 100
>
># Detect ICMP Traffic with Large or Unusual Payloads
>index=bro sourcetype=corelight_icmp | stats avg(payload_size) as avg_payload, max(payload_size) as max_payload by id.orig_h, id.resp_h | where avg_payload > 100 OR max_payload > 200
>
># Detect TCP or UDP Traffic on Unusual Ports with No Known Service
>index=bro sourcetype=corelight_conn | where service="-" AND (proto="tcp" OR proto="udp") | stats count by id.orig_h, id.resp_p, proto | where count > 100
>
># Detect Protocol Anomalies Using JA3 Fingerprints
>index=bro sourcetype=corelight_ssl | stats count by ja3 | where count < 10
>
>```
></details>

---

</details>

<details><summary>T1090 - Proxy</summary>

>[T1090 MITRE Page](https://attack.mitre.org/techniques/T1090)
>
><details><summary>Description</summary>
>
> Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. (Citation: Trend Micro APT Attack Tools) Adversaries use these types of proxies to manage command and control communications, reduce the number of simultaneous outbound network connections, provide resiliency in the face of connection loss, or to ride over existing trusted communications paths between victims to avoid suspicion. Adversaries may chain together multiple proxies to further disguise the source of malicious traffic.
> 
> Adversaries can also take advantage of routing schemes in Content Delivery Networks (CDNs) to proxy command and control traffic.
></details>
>
><details><summary>Detection</summary>
>
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server or between clients that should not or often do not communicate with one another). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used. (Citation: University of Birmingham C2)
> 
> Consider monitoring for traffic to known anonymity networks (such as [Tor](https://attack.mitre.org/software/S0183)).
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Connections to Known Proxy Services
>index=bro sourcetype=corelight_conn | lookup proxy_list.csv ip as id.resp_h OUTPUT ip as proxy_ip | where isnotnull(proxy_ip) | stats count by id.orig_h, id.resp_h, dest_port
>
># Detect HTTP CONNECT Method Usage
>index=bro sourcetype=corelight_http | search method=CONNECT | stats count by src_ip, dest_ip, uri
>
># Detect Unusual Proxy-Like Behavior via Multiple Protocols
>index=bro sourcetype=corelight_conn | stats values(dest_port) as ports, count by id.orig_h | where mvcount(ports) > 5
>
># Detect Anomalous User-Agent Strings Suggesting Proxy
>index=bro sourcetype=corelight_http | stats count by user_agent | where count < 10
>
>```
></details>

><details><summary><strong>T1090.004 - Proxy: Domain Fronting</strong></summary>
>
><br>
>
>>[T1090.004 MITRE Page](https://attack.mitre.org/techniques/T1090/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may take advantage of routing schemes in Content Delivery Networks (CDNs) and other services which host multiple domains to obfuscate the intended destination of HTTPS traffic or traffic tunneled through HTTPS. (Citation: Fifield Blocking Resistent Communication through domain fronting 2015) Domain fronting involves using different domain names in the SNI field of the TLS header and the Host field of the HTTP header. If both domains are served from the same CDN, then the CDN may route to the address specified in the HTTP header after unwrapping the TLS header. A variation of the the technique, "domainless" fronting, utilizes a SNI field that is left blank; this may allow the fronting to work even when the CDN attempts to validate that the SNI and HTTP Host fields match (if the blank SNI fields are ignored).
>> 
>> For example, if domain-x and domain-y are customers of the same CDN, it is possible to place domain-x in the TLS header and domain-y in the HTTP header. Traffic will appear to be going to domain-x, however the CDN may route it to domain-y.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> If SSL inspection is in place or the traffic is not encrypted, the Host field of the HTTP header can be checked if it matches the HTTPS SNI or against a blocklist or allowlist of domain names. (Citation: Fifield Blocking Resistent Communication through domain fronting 2015)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1090.002 - Proxy: External Proxy</strong></summary>
>
><br>
>
>>[T1090.002 MITRE Page](https://attack.mitre.org/techniques/T1090/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use an external proxy to act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. (Citation: Trend Micro APT Attack Tools) Adversaries use these types of proxies to manage command and control communications, to provide resiliency in the face of connection loss, or to ride over existing trusted communications paths to avoid suspicion.
>> 
>> External connection proxies are used to mask the destination of C2 traffic and are typically implemented with port redirectors. Compromised systems outside of the victim environment may be used for these purposes, as well as purchased infrastructure such as cloud-based resources or virtual private servers. Proxies may be chosen based on the low likelihood that a connection to them from a compromised system would be investigated. Victim systems would communicate directly with the external proxy on the Internet and then the proxy would forward communications to the C2 server.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows, such as a client sending significantly more data than it receives from an external server. Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Use of Internal Web Proxies
>>index=bro sourcetype=corelight_http | lookup internal_web_proxies.csv ip as id.resp_h OUTPUT ip as proxy_ip | where isnotnull(proxy_ip) | stats count by id.orig_h, id.resp_h, uri
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1090.001 - Proxy: Internal Proxy</strong></summary>
>
><br>
>
>>[T1090.001 MITRE Page](https://attack.mitre.org/techniques/T1090/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use an internal proxy to direct command and control traffic between two or more systems in a compromised environment. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. (Citation: Trend Micro APT Attack Tools) Adversaries use internal proxies to manage command and control communications inside a compromised environment, to reduce the number of simultaneous outbound network connections, to provide resiliency in the face of connection loss, or to ride over existing trusted communications paths between infected systems to avoid suspicion. Internal proxy connections may use common peer-to-peer (p2p) networking protocols, such as SMB, to better blend in with the environment.
>> 
>> By using a compromised internal system as a proxy, adversaries may conceal the true destination of C2 traffic while reducing the need for numerous connections to external systems.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Analyze network data for uncommon data flows between clients that should not or often do not communicate with one another. Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect communications that do not follow the expected protocol behavior for the port that is being used.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Proxy via Internal Proxy Tools (e.g., SOCKS Proxy)
>>index=bro sourcetype=corelight_conn | where dest_port IN (1080, 1081) | stats count by id.orig_h, id.resp_h, dest_port
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1090.003 - Proxy: Multi-hop Proxy</strong></summary>
>
><br>
>
>>[T1090.003 MITRE Page](https://attack.mitre.org/techniques/T1090/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may chain together multiple proxies to disguise the source of malicious traffic. Typically, a defender will be able to identify the last proxy traffic traversed before it enters their network; the defender may or may not be able to identify any previous proxies before the last-hop proxy. This technique makes identifying the original source of the malicious traffic even more difficult by requiring the defender to trace malicious traffic through several proxies to identify its source.
>> 
>> For example, adversaries may construct or use onion routing networks – such as the publicly available [Tor](https://attack.mitre.org/software/S0183) network – to transport encrypted C2 traffic through a compromised population, allowing communication with any device within the network.(Citation: Onion Routing) Adversaries may also use operational relay box (ORB) networks composed of virtual private servers (VPS), Internet of Things (IoT) devices, smart devices, and end-of-life routers to obfuscate their operations.(Citation: ORB Mandiant) 
>> 
>> In the case of network infrastructure, it is possible for an adversary to leverage multiple compromised devices to create a multi-hop proxy chain (i.e., [Network Devices](https://attack.mitre.org/techniques/T1584/008)). By leveraging [Patch System Image](https://attack.mitre.org/techniques/T1601/001) on routers, adversaries can add custom code to the affected network devices that will implement onion routing between those nodes. This method is dependent upon the [Network Boundary Bridging](https://attack.mitre.org/techniques/T1599) method allowing the adversaries to cross the protected network boundary of the Internet perimeter and into the organization’s Wide-Area Network (WAN).  Protocols such as ICMP may be used as a transport.  
>> 
>> Similarly, adversaries may abuse peer-to-peer (P2P) and blockchain-oriented infrastructure to implement routing between a decentralized network of peers.(Citation: NGLite Trojan)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> When observing use of Multi-hop proxies, network data from the actual command and control servers could allow correlating incoming and outgoing flows to trace malicious traffic back to its source. Multi-hop proxies can also be detected by alerting on traffic to known anonymity networks (such as [Tor](https://attack.mitre.org/software/S0183)) or known adversary infrastructure that uses this technique.
>> 
>> In context of network devices, monitor traffic for encrypted communications from the Internet that is addressed to border routers.  Compare this traffic with the configuration to determine whether it matches with any configured site-to-site Virtual Private Network (VPN) connections the device was intended to have. Monitor traffic for encrypted communications originating from potentially breached routers that is addressed to other routers within the organization.  Compare the source and destination with the configuration of the device to determine if these channels are an authorized Virtual Private Network (VPN) connections or other encrypted modes of communication. Monitor ICMP traffic from the Internet that is addressed to border routers and is encrypted.  Few if any legitimate use cases exist for sending encrypted data to a network device via ICMP.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect External Proxy or VPN Connections
>>index=bro (sourcetype=corelight_ssl OR sourcetype=corelight_ssh) | lookup proxy_vpn_list.csv ip as id.resp_h OUTPUT ip as proxy_ip | where isnotnull(proxy_ip) | stats count by id.orig_h, id.resp_h, dest_port
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1219 - Remote Access Tools</summary>

>[T1219 MITRE Page](https://attack.mitre.org/techniques/T1219)
>
><details><summary>Description</summary>
>
> An adversary may use legitimate remote access tools to establish an interactive command and control channel within a network. Remote access tools create a session between two trusted hosts through a graphical interface, a command line interaction, a protocol tunnel via development or management software, or hardware-level access such as KVM (Keyboard, Video, Mouse) over IP solutions. Desktop support software (usually graphical interface) and remote management software (typically command line interface) allow a user to control a computer remotely as if they are a local user inheriting the user or software permissions. This software is commonly used for troubleshooting, software installation, and system management.(Citation: Symantec Living off the Land)(Citation: CrowdStrike 2015 Global Threat Report)(Citation: CrySyS Blog TeamSpy) Adversaries may similarly abuse response features included in EDR and other defensive tools that enable remote access.
> 
> Remote access tools may be installed and used post-compromise as an alternate communications channel for redundant access or to establish an interactive remote desktop session with the target system. It may also be used as a malware component to establish a reverse connection or back-connect to a service or adversary-controlled system.
> 
> Installation of many remote access tools may also include persistence (e.g., the software's installation routine creates a [Windows Service](https://attack.mitre.org/techniques/T1543/003)). Remote access modules/features may also exist as part of otherwise existing software (e.g., Google Chrome’s Remote Desktop).(Citation: Google Chrome Remote Desktop)(Citation: Chrome Remote Desktop)
></details>
>
><details><summary>Detection</summary>
>
> Monitor for applications and processes related to remote admin tools. Correlate activity with other suspicious behavior that may reduce false positives if these tools are used by legitimate users and administrators.
> 
> Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Analyze packet contents to detect application layer protocols that do not follow the expected protocol for the port that is being used.
> 
> [Domain Fronting](https://attack.mitre.org/techniques/T1090/004) may be used in conjunction to avoid defenses. Adversaries will likely need to deploy and/or install these remote tools to compromised systems. It may be possible to detect or prevent the installation of these tools with host-based solutions.
></details>
>
><details><summary>Data Sources</summary>
>
>- Drive: Drive Creation
>-  Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
>-  Process: Process Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Connections to Common Remote Access Software (RAS) Ports
>index=bro sourcetype=corelight_conn | where id.resp_p IN (3389, 5900, 5938) | stats count by id.orig_h, id.resp_h, id.resp_p
>
># Detect Outbound RDP Sessions
>index=bro sourcetype=corelight_rdp | stats count by id.orig_h, id.resp_h
>
># Detect VNC Traffic
>index=bro sourcetype=corelight_conn | where id.resp_p=5900 | stats count by id.orig_h, id.resp_h
>
>```
></details>

><details><summary><strong>T1219.001 - Remote Access Tools: IDE Tunneling</strong></summary>
>
><br>
>
>>[T1219.001 MITRE Page](https://attack.mitre.org/techniques/T1219/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may abuse Integrated Development Environment (IDE) software with remote development features to establish an interactive command and control channel on target systems within a network. IDE tunneling combines SSH, port forwarding, file sharing, and debugging into a single secure connection, letting developers work on remote systems as if they were local. Unlike SSH and port forwarding, IDE tunneling encapsulates an entire session and may use proprietary tunneling protocols alongside SSH, allowing adversaries to blend in with legitimate development workflows. Some IDEs, like Visual Studio Code, also provide CLI tools (e.g., `code tunnel`) that adversaries may use to programmatically establish tunnels and generate web-accessible URLs for remote access. These tunnels can be authenticated through accounts such as GitHub, enabling the adversary to control the compromised system via a legitimate developer portal.(Citation: sentinelone operationDigitalEye Dec 2024)(Citation: Unit42 Chinese VSCode 06 September 2024)(Citation: Thornton tutorial VSCode shell September 2023)
>> 
>> Additionally, adversaries may use IDE tunneling for persistence. Some IDEs, such as Visual Studio Code and JetBrains, support automatic reconnection. Adversaries may configure the IDE to auto-launch at startup, re-establishing the tunnel upon execution. Compromised developer machines may also be exploited as jump hosts to move further into the network.
>> 
>> IDE tunneling tools may be built-in or installed as [IDE Extensions](https://attack.mitre.org/techniques/T1176/002).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Creation
>>-  Network Traffic: Network Connection Creation
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect TeamViewer Network Connections
>>index=bro sourcetype=corelight_conn | lookup teamviewer_ips.csv ip as id.resp_h OUTPUT ip as teamviewer_ip | where isnotnull(teamviewer_ip) | stats count by id.orig_h, id.resp_h
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1219.003 - Remote Access Tools: Remote Access Hardware</strong></summary>
>
><br>
>
>>[T1219.003 MITRE Page](https://attack.mitre.org/techniques/T1219/003)
>>
>><details><summary>Description</summary>
>>
>> An adversary may use legitimate remote access hardware to establish an interactive command and control channel to target systems within networks. These services, including IP-based keyboard, video, or mouse (KVM) devices such as TinyPilot and PiKVM, are commonly used as legitimate tools and may be allowed by peripheral device policies within a target environment.  
>> 
>> Remote access hardware may be physically installed and used post-compromise as an alternate communications channel for redundant access or as a way to establish an interactive remote session with the target system. Using hardware-based remote access tools may allow threat actors to bypass software security solutions and gain more control over the compromised device(s).(Citation: Palo Alto Unit 42 North Korean IT Workers 2024)(Citation: Google Cloud Threat Intelligence DPRK IT Workers 2024)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Drive: Drive Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Remote Desktop Protocol Enumeration or Brute Force
>>index=bro sourcetype=corelight_rdp | stats count by id.orig_h, id.resp_h | where count > 10
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1219.002 - Remote Access Tools: Remote Desktop Software</strong></summary>
>
><br>
>
>>[T1219.002 MITRE Page](https://attack.mitre.org/techniques/T1219/002)
>>
>><details><summary>Description</summary>
>>
>> An adversary may use legitimate desktop support software to establish an interactive command and control channel to target systems within networks. Desktop support software provides a graphical interface for remotely controlling another computer, transmitting the display output, keyboard input, and mouse control between devices using various protocols. Desktop support software, such as `VNC`, `Team Viewer`, `AnyDesk`, `ScreenConnect`, `LogMein`, `AmmyyAdmin`, and other remote monitoring and management (RMM) tools, are commonly used as legitimate technical support software and may be allowed by application control within a target environment.(Citation: Symantec Living off the Land)(Citation: CrowdStrike 2015 Global Threat Report)(Citation: CrySyS Blog TeamSpy) 
>>  
>> Remote access modules/features may also exist as part of otherwise existing software such as Zoom or Google Chrome’s Remote Desktop.(Citation: Google Chrome Remote Desktop)(Citation: Chrome Remote Desktop) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect AnyDesk Remote Access Traffic
>>index=bro sourcetype=corelight_conn | lookup anydesk_ips.csv ip as id.resp_h OUTPUT ip as anydesk_ip | where isnotnull(anydesk_ip) | stats count by id.orig_h, id.resp_h
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1205 - Traffic Signaling</summary>

>[T1205 MITRE Page](https://attack.mitre.org/techniques/T1205)
>
><details><summary>Description</summary>
>
> Adversaries may use traffic signaling to hide open ports or other malicious functionality used for persistence or command and control. Traffic signaling involves the use of a magic value or sequence that must be sent to a system to trigger a special response, such as opening a closed port or executing a malicious task. This may take the form of sending a series of packets with certain characteristics before a port will be opened that the adversary can use for command and control. Usually this series of packets consists of attempted connections to a predefined sequence of closed ports (i.e. [Port Knocking](https://attack.mitre.org/techniques/T1205/001)), but can involve unusual flags, specific strings, or other unique characteristics. After the sequence is completed, opening a port may be accomplished by the host-based firewall, but could also be implemented by custom software.
> 
> Adversaries may also communicate with an already open port, but the service listening on that port will only respond to commands or trigger other malicious functionality if passed the appropriate magic value(s).
> 
> The observation of the signal packets to trigger the communication can be conducted through different methods. One means, originally implemented by Cd00r (Citation: Hartrell cd00r 2002), is to use the libpcap libraries to sniff for the packets in question. Another method leverages raw sockets, which enables the malware to use ports that are already open for use by other programs.
> 
> On network devices, adversaries may use crafted packets to enable [Network Device Authentication](https://attack.mitre.org/techniques/T1556/004) for standard services offered by the device such as telnet.  Such signaling may also be used to open a closed service port such as telnet, or to trigger module modification of malware implants on the device, adding, removing, or changing malicious capabilities.  Adversaries may use crafted packets to attempt to connect to one or more (open or closed) ports, but may also attempt to connect to a router interface, broadcast, and network address IP on the same port in order to achieve their goals and objectives.(Citation: Cisco Synful Knock Evolution)(Citation: Mandiant - Synful Knock)(Citation: Cisco Blog Legacy Device Attacks)  To enable this traffic signaling on embedded devices, adversaries must first achieve and leverage [Patch System Image](https://attack.mitre.org/techniques/T1601/001) due to the monolithic nature of the architecture.
> 
> Adversaries may also use the Wake-on-LAN feature to turn on powered off systems. Wake-on-LAN is a hardware feature that allows a powered down system to be powered on, or woken up, by sending a magic packet to it. Once the system is powered on, it may become a target for lateral movement.(Citation: Bleeping Computer - Ryuk WoL)(Citation: AMD Magic Packet)
></details>
>
><details><summary>Detection</summary>
>
> Record network packets sent to and from the system, looking for extraneous packets that do not belong to established flows.
> 
> The Wake-on-LAN magic packet consists of 6 bytes of <code>FF</code> followed by sixteen repetitions of the target system's IEEE address. Seeing this string anywhere in a packet's payload may be indicative of a Wake-on-LAN attempt.(Citation: GitLab WakeOnLAN)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
>-  Process: Process Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect DNS-Based Signaling
>index=bro sourcetype=corelight_dns | stats count by query, src_ip | where query LIKE "%signal%" OR query LIKE "%cmd%" OR query LIKE "%control%"
>
># Detect HTTP Signaling Patterns
>index=bro sourcetype=corelight_http | search uri_path="*cmd*" OR uri_query="*signal*" | stats count by src_ip, uri_path, uri_query
>
>```
></details>

><details><summary><strong>T1205.001 - Traffic Signaling: Port Knocking</strong></summary>
>
><br>
>
>>[T1205.001 MITRE Page](https://attack.mitre.org/techniques/T1205/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use port knocking to hide open ports used for persistence or command and control. To enable a port, an adversary sends a series of attempted connections to a predefined sequence of closed ports. After the sequence is completed, opening a port is often accomplished by the host based firewall, but could also be implemented by custom software.
>> 
>> This technique has been observed both for the dynamic opening of a listening port as well as the initiating of a connection to a listening server on a different system.
>> 
>> The observation of the signal packets to trigger the communication can be conducted through different methods. One means, originally implemented by Cd00r (Citation: Hartrell cd00r 2002), is to use the libpcap libraries to sniff for the packets in question. Another method leverages raw sockets, which enables the malware to use ports that are already open for use by other programs.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Record network packets sent to and from the system, looking for extraneous packets that do not belong to established flows.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect C2 Using DNS TXT Records for Signaling
>>index=bro sourcetype=corelight_dns | where query_type="TXT" | stats count by query, src_ip
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1205.002 - Traffic Signaling: Socket Filters</strong></summary>
>
><br>
>
>>[T1205.002 MITRE Page](https://attack.mitre.org/techniques/T1205/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attach filters to a network socket to monitor then activate backdoors used for persistence or command and control. With elevated permissions, adversaries can use features such as the `libpcap` library to open sockets and install filters to allow or disallow certain types of data to come through the socket. The filter may apply to all traffic passing through the specified network interface (or every interface if not specified). When the network interface receives a packet matching the filter criteria, additional actions can be triggered on the host, such as activation of a reverse shell.
>> 
>> To establish a connection, an adversary sends a crafted packet to the targeted host that matches the installed filter criteria.(Citation: haking9 libpcap network sniffing) Adversaries have used these socket filters to trigger the installation of implants, conduct ping backs, and to invoke command shells. Communication with these socket filters may also be used in conjunction with [Protocol Tunneling](https://attack.mitre.org/techniques/T1572).(Citation: exatrack bpf filters passive backdoors)(Citation: Leonardo Turla Penquin May 2020)
>> 
>> Filters can be installed on any Unix-like platform with `libpcap` installed or on Windows hosts using `Winpcap`.  Adversaries may use either `libpcap` with `pcap_setfilter` or the standard library function `setsockopt` with `SO_ATTACH_FILTER` options. Since the socket connection is not active until the packet is received, this behavior may be difficult to detect due to the lack of activity on a host, low CPU overhead, and limited visibility into raw socket usage.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Identify running processes with raw sockets. Ensure processes listed have a need for an open raw socket and are in accordance with enterprise policy.(Citation: crowdstrike bpf socket filters)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect HTTP POST Requests with Encoded Command Data
>>index=bro sourcetype=corelight_http | search method=POST | where like(body, "%base64%") OR like(body, "%=\r\ %") | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1102 - Web Service</summary>

>[T1102 MITRE Page](https://attack.mitre.org/techniques/T1102)
>
><details><summary>Description</summary>
>
> Adversaries may use an existing, legitimate external Web service as a means for relaying data to/from a compromised system. Popular websites, cloud services, and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google, Microsoft, or Twitter, makes it easier for adversaries to hide in expected noise.(Citation: Broadcom BirdyClient Microsoft Graph API 2024) Web service providers commonly use SSL/TLS encryption, giving adversaries an added level of protection.
> 
> Use of Web services may also protect back-end C2 infrastructure from discovery through malware binary analysis while also enabling operational resiliency (since this infrastructure may be dynamically changed).
></details>
>
><details><summary>Detection</summary>
>
> Host data that can relate unknown or suspicious process activity using a network connection is important to supplement any existing indicators of compromise based on malware command and control signatures and infrastructure or the presence of strong encryption. Packet capture analysis will require SSL/TLS inspection if data is encrypted. Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). User behavior monitoring may help to detect abnormal patterns of activity.(Citation: University of Birmingham C2)
></details>
>
><details><summary>Data Sources</summary>
>
>- Network Traffic: Network Connection Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Detect Suspicious Web Service Usage Over HTTP/S
>index=bro sourcetype=corelight_http OR sourcetype=corelight_ssl | stats count by src_ip, dest_ip, uri, user_agent | where count > 100
>
># Detect Access to Cloud Storage Services
>index=bro sourcetype=corelight_http OR sourcetype=corelight_ssl | search uri="*amazonaws.com*" OR uri="*blob.core.windows.net*" OR uri="*googleapis.com*" | stats count by src_ip, uri
>
>```
></details>

><details><summary><strong>T1102.002 - Web Service: Bidirectional Communication</strong></summary>
>
><br>
>
>>[T1102.002 MITRE Page](https://attack.mitre.org/techniques/T1102/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use an existing, legitimate external Web service as a means for sending commands to and receiving output from a compromised system over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems can then send the output from those commands back over that Web service channel. The return traffic may occur in a variety of ways, depending on the Web service being utilized. For example, the return traffic may take the form of the compromised system posting a comment on a forum, issuing a pull request to development project, updating a document hosted on a Web service, or by sending a Tweet. 
>> 
>> Popular websites and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google or Twitter, makes it easier for adversaries to hide in expected noise. Web service providers commonly use SSL/TLS encryption, giving adversaries an added level of protection. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Host data that can relate unknown or suspicious process activity using a network connection is important to supplement any existing indicators of compromise based on malware command and control signatures and infrastructure or the presence of strong encryption. Packet capture analysis will require SSL/TLS inspection if data is encrypted. Analyze network data for uncommon data flows (e.g., a client sending significantly more data than it receives from a server). User behavior monitoring may help to detect abnormal patterns of activity.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Use of Social Media or Messaging Web Services
>>index=bro sourcetype=corelight_http OR sourcetype=corelight_ssl | search uri="*facebook.com*" OR uri="*twitter.com*" OR uri="*telegram.org*" | stats count by src_ip, uri
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1102.001 - Web Service: Dead Drop Resolver</strong></summary>
>
><br>
>
>>[T1102.001 MITRE Page](https://attack.mitre.org/techniques/T1102/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use an existing, legitimate external Web service to host information that points to additional command and control (C2) infrastructure. Adversaries may post content, known as a dead drop resolver, on Web services with embedded (and often obfuscated/encoded) domains or IP addresses. Once infected, victims will reach out to and be redirected by these resolvers.
>> 
>> Popular websites and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google or Twitter, makes it easier for adversaries to hide in expected noise. Web service providers commonly use SSL/TLS encryption, giving adversaries an added level of protection.
>> 
>> Use of a dead drop resolver may also protect back-end C2 infrastructure from discovery through malware binary analysis while also enabling operational resiliency (since this infrastructure may be dynamically changed).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Host data that can relate unknown or suspicious process activity using a network connection is important to supplement any existing indicators of compromise based on malware command and control signatures and infrastructure or the presence of strong encryption. Packet capture analysis will require SSL/TLS inspection if data is encrypted. User behavior monitoring may help to detect abnormal patterns of activity.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Use of Web Shells via HTTP Requests
>>index=bro sourcetype=corelight_http | search uri_path IN ("*/shell.php", "*/cmd.php", "*/admin.cgi") AND method=POST | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1102.003 - Web Service: One-Way Communication</strong></summary>
>
><br>
>
>>[T1102.003 MITRE Page](https://attack.mitre.org/techniques/T1102/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use an existing, legitimate external Web service as a means for sending commands to a compromised system without receiving return output over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems may opt to send the output from those commands back over a different C2 channel, including to another distinct Web service. Alternatively, compromised systems may return no output at all in cases where adversaries want to send instructions to systems and do not want a response.
>> 
>> Popular websites and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google or Twitter, makes it easier for adversaries to hide in expected noise. Web service providers commonly use SSL/TLS encryption, giving adversaries an added level of protection.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Host data that can relate unknown or suspicious process activity using a network connection is important to supplement any existing indicators of compromise based on malware command and control signatures and infrastructure or the presence of strong encryption. Packet capture analysis will require SSL/TLS inspection if data is encrypted. Analyze network data for uncommon data flows. User behavior monitoring may help to detect abnormal patterns of activity.(Citation: University of Birmingham C2)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Connection Creation
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Detect Use of Popular File Sharing Services
>>index=bro sourcetype=corelight_http OR sourcetype=corelight_ssl | search uri="*dropbox.com*" OR uri="*drive.google.com*" OR uri="*mega.nz*" | stats count by src_ip, uri
>>
>>```
>></details>
></details>