The adversary is trying to steal account names and passwords.

Credential Access consists of techniques for stealing credentials like account names and passwords. Techniques used to get credentials include keylogging or credential dumping. Using legitimate credentials can give adversaries access to systems, make them harder to detect, and provide the opportunity to create more accounts to help achieve their goals.

[Credential Access MITRE Page](https://attack.mitre.org/tactics/TA0006)

<details><summary>T1557 - Adversary-in-the-Middle</summary>

>[T1557 MITRE Page](https://attack.mitre.org/techniques/T1557)
>
><details><summary>Description</summary>
>
> Adversaries may attempt to position themselves between two or more networked devices using an adversary-in-the-middle (AiTM) technique to support follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040), [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002), or replay attacks ([Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212)). By abusing features of common networking protocols that can determine the flow of network traffic (e.g. ARP, DNS, LLMNR, etc.), adversaries may force a device to communicate through an adversary controlled system so they can collect information or perform additional actions.(Citation: Rapid7 MiTM Basics)
> 
> For example, adversaries may manipulate victim DNS settings to enable other malicious activities such as preventing/redirecting users from accessing legitimate sites and/or pushing additional malware.(Citation: ttint_rat)(Citation: dns_changer_trojans)(Citation: ad_blocker_with_miner) Adversaries may also manipulate DNS and leverage their position in order to intercept user credentials, including access tokens ([Steal Application Access Token](https://attack.mitre.org/techniques/T1528)) and session cookies ([Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539)).(Citation: volexity_0day_sophos_FW)(Citation: Token tactics) [Downgrade Attack](https://attack.mitre.org/techniques/T1562/010)s can also be used to establish an AiTM position, such as by negotiating a less secure, deprecated, or weaker version of communication protocol (SSL/TLS) or encryption algorithm.(Citation: mitm_tls_downgrade_att)(Citation: taxonomy_downgrade_att_tls)(Citation: tlseminar_downgrade_att)
> 
> Adversaries may also leverage the AiTM position to attempt to monitor and/or modify traffic, such as in [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002). Adversaries can setup a position similar to AiTM to prevent traffic from flowing to the appropriate destination, potentially to [Impair Defenses](https://attack.mitre.org/techniques/T1562) and/or in support of a [Network Denial of Service](https://attack.mitre.org/techniques/T1498).
></details>
>
><details><summary>Detection</summary>
>
> Monitor network traffic for anomalies associated with known AiTM behavior. Consider monitoring for modifications to system configuration files involved in shaping network traffic flow.
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
>-  Service: Service Creation
>-  Windows Registry: Windows Registry Key Modification
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1557.002 - Adversary-in-the-Middle: ARP Cache Poisoning</strong></summary>
>
><br>
>
>>[T1557.002 MITRE Page](https://attack.mitre.org/techniques/T1557/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may poison Address Resolution Protocol (ARP) caches to position themselves between the communication of two or more networked devices. This activity may be used to enable follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040) or [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002).
>> 
>> The ARP protocol is used to resolve IPv4 addresses to link layer addresses, such as a media access control (MAC) address.(Citation: RFC826 ARP) Devices in a local network segment communicate with each other by using link layer addresses. If a networked device does not have the link layer address of a particular networked device, it may send out a broadcast ARP request to the local network to translate the IP address to a MAC address. The device with the associated IP address directly replies with its MAC address. The networked device that made the ARP request will then use as well as store that information in its ARP cache.
>> 
>> An adversary may passively wait for an ARP request to poison the ARP cache of the requesting device. The adversary may reply with their MAC address, thus deceiving the victim by making them believe that they are communicating with the intended networked device. For the adversary to poison the ARP cache, their reply must be faster than the one made by the legitimate IP address owner. Adversaries may also send a gratuitous ARP reply that maliciously announces the ownership of a particular IP address to all the devices in the local network segment.
>> 
>> The ARP protocol is stateless and does not require authentication. Therefore, devices may wrongly add or update the MAC address of the IP address in their ARP cache.(Citation: Sans ARP Spoofing Aug 2003)(Citation: Cylance Cleaver)
>> 
>> Adversaries may use ARP cache poisoning as a means to intercept network traffic. This activity may be used to collect and/or relay data such as credentials, especially those sent over an insecure, unencrypted protocol.(Citation: Sans ARP Spoofing Aug 2003)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor network traffic for unusual ARP traffic, gratuitous ARP replies may be suspicious. 
>> 
>> Consider collecting changes to ARP caches across endpoints for signs of ARP poisoning. For example, if multiple IP addresses map to a single MAC address, this could be an indicator that the ARP cache has been poisoned.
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
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1557.003 - Adversary-in-the-Middle: DHCP Spoofing</strong></summary>
>
><br>
>
>>[T1557.003 MITRE Page](https://attack.mitre.org/techniques/T1557/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may redirect network traffic to adversary-owned systems by spoofing Dynamic Host Configuration Protocol (DHCP) traffic and acting as a malicious DHCP server on the victim network. By achieving the adversary-in-the-middle (AiTM) position, adversaries may collect network communications, including passed credentials, especially those sent over insecure, unencrypted protocols. This may also enable follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040) or [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002).
>> 
>> DHCP is based on a client-server model and has two functionalities: a protocol for providing network configuration settings from a DHCP server to a client and a mechanism for allocating network addresses to clients.(Citation: rfc2131) The typical server-client interaction is as follows: 
>> 
>> 1. The client broadcasts a `DISCOVER` message.
>> 
>> 2. The server responds with an `OFFER` message, which includes an available network address. 
>> 
>> 3. The client broadcasts a `REQUEST` message, which includes the network address offered. 
>> 
>> 4. The server acknowledges with an `ACK` message and the client receives the network configuration parameters.
>> 
>> Adversaries may spoof as a rogue DHCP server on the victim network, from which legitimate hosts may receive malicious network configurations. For example, malware can act as a DHCP server and provide adversary-owned DNS servers to the victimized computers.(Citation: new_rogue_DHCP_serv_malware)(Citation: w32.tidserv.g) Through the malicious network configurations, an adversary may achieve the AiTM position, route client traffic through adversary-controlled systems, and collect information from the client network.
>> 
>> DHCPv6 clients can receive network configuration information without being assigned an IP address by sending a <code>INFORMATION-REQUEST (code 11)</code> message to the <code>All_DHCP_Relay_Agents_and_Servers</code> multicast address.(Citation: rfc3315) Adversaries may use their rogue DHCP server to respond to this request message with malicious network configurations.
>> 
>> Rather than establishing an AiTM position, adversaries may also abuse DHCP spoofing to perform a DHCP exhaustion attack (i.e, [Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002)) by generating many broadcast DISCOVER messages to exhaust a network’s DHCP allocation pool. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor network traffic for suspicious/malicious behavior involving DHCP, such as changes in DNS and/or gateway parameters. Additionally, monitor Windows logs for Event IDs (EIDs) 1341, 1342, 1020 and 1063, which specify that the IP allocations are low or have run out; these EIDs may indicate a denial of service attack.(Citation: dhcp_serv_op_events)(Citation: solution_monitor_dhcp_scopes)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1557.004 - Adversary-in-the-Middle: Evil Twin</strong></summary>
>
><br>
>
>>[T1557.004 MITRE Page](https://attack.mitre.org/techniques/T1557/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may host seemingly genuine Wi-Fi access points to deceive users into connecting to malicious networks as a way of supporting follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040), [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002), or [Input Capture](https://attack.mitre.org/techniques/T1056).(Citation: Australia ‘Evil Twin’)
>> 
>> By using a Service Set Identifier (SSID) of a legitimate Wi-Fi network, fraudulent Wi-Fi access points may trick devices or users into connecting to malicious Wi-Fi networks.(Citation: Kaspersky evil twin)(Citation: medium evil twin)  Adversaries may provide a stronger signal strength or block access to Wi-Fi access points to coerce or entice victim devices into connecting to malicious networks.(Citation: specter ops evil twin)  A Wi-Fi Pineapple – a network security auditing and penetration testing tool – may be deployed in Evil Twin attacks for ease of use and broader range. Custom certificates may be used in an attempt to intercept HTTPS traffic. 
>> 
>> Similarly, adversaries may also listen for client devices sending probe requests for known or previously connected networks (Preferred Network Lists or PNLs). When a malicious access point receives a probe request, adversaries can respond with the same SSID to imitate the trusted, known network.(Citation: specter ops evil twin)  Victim devices are led to believe the responding access point is from their PNL and initiate a connection to the fraudulent network.
>> 
>> Upon logging into the malicious Wi-Fi access point, a user may be directed to a fake login page or captive portal webpage to capture the victim’s credentials. Once a user is logged into the fraudulent Wi-Fi network, the adversary may able to monitor network activity, manipulate data, or steal additional credentials. Locations with high concentrations of public Wi-Fi access, such as airports, coffee shops, or libraries, may be targets for adversaries to set up illegitimate Wi-Fi access points. 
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
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1557.001 - Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay</strong></summary>
>
><br>
>
>>[T1557.001 MITRE Page](https://attack.mitre.org/techniques/T1557/001)
>>
>><details><summary>Description</summary>
>>
>> By responding to LLMNR/NBT-NS network traffic, adversaries may spoof an authoritative source for name resolution to force communication with an adversary controlled system. This activity may be used to collect or relay authentication materials. 
>> 
>> Link-Local Multicast Name Resolution (LLMNR) and NetBIOS Name Service (NBT-NS) are Microsoft Windows components that serve as alternate methods of host identification. LLMNR is based upon the Domain Name System (DNS) format and allows hosts on the same local link to perform name resolution for other hosts. NBT-NS identifies systems on a local network by their NetBIOS name. (Citation: Wikipedia LLMNR)(Citation: TechNet NetBIOS)
>> 
>> Adversaries can spoof an authoritative source for name resolution on a victim network by responding to LLMNR (UDP 5355)/NBT-NS (UDP 137) traffic as if they know the identity of the requested host, effectively poisoning the service so that the victims will communicate with the adversary controlled system. If the requested host belongs to a resource that requires identification/authentication, the username and NTLMv2 hash will then be sent to the adversary controlled system. The adversary can then collect the hash information sent over the wire through tools that monitor the ports for traffic or through [Network Sniffing](https://attack.mitre.org/techniques/T1040) and crack the hashes offline through [Brute Force](https://attack.mitre.org/techniques/T1110) to obtain the plaintext passwords.
>> 
>> In some cases where an adversary has access to a system that is in the authentication path between systems or when automated scans that use credentials attempt to authenticate to an adversary controlled system, the NTLMv1/v2 hashes can be intercepted and relayed to access and execute code against a target system. The relay step can happen in conjunction with poisoning but may also be independent of it.(Citation: byt3bl33d3r NTLM Relaying)(Citation: Secure Ideas SMB Relay) Additionally, adversaries may encapsulate the NTLMv1/v2 hashes into various protocols, such as LDAP, SMB, MSSQL and HTTP, to expand and use multiple services with the valid NTLM response. 
>> 
>> Several tools may be used to poison name services within local networks such as NBNSpoof, Metasploit, and [Responder](https://attack.mitre.org/software/S0174).(Citation: GitHub NBNSpoof)(Citation: Rapid7 LLMNR Spoofer)(Citation: GitHub Responder)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor <code>HKLM\Software\Policies\Microsoft\Windows NT\DNSClient</code> for changes to the "EnableMulticast" DWORD value. A value of “0” indicates LLMNR is disabled. (Citation: Sternsecurity LLMNR-NBTNS)
>> 
>> Monitor for traffic on ports UDP 5355 and UDP 137 if LLMNR/NetBIOS is disabled by security policy.
>> 
>> Deploy an LLMNR/NBT-NS spoofing detection tool.(Citation: GitHub Conveigh) Monitoring of Windows event logs for event IDs 4697 and 7045 may help in detecting successful relay techniques.(Citation: Secure Ideas SMB Relay)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>>-  Service: Service Creation
>>-  Windows Registry: Windows Registry Key Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1110 - Brute Force</summary>

>[T1110 MITRE Page](https://attack.mitre.org/techniques/T1110)
>
><details><summary>Description</summary>
>
> Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.(Citation: TrendMicro Pawn Storm Dec 2020) Without knowledge of the password for an account or set of accounts, an adversary may systematically guess the password using a repetitive or iterative mechanism.(Citation: Dragos Crashoverride 2018) Brute forcing passwords can take place via interaction with a service that will check the validity of those credentials or offline against previously acquired credential data, such as password hashes.
> 
> Brute forcing credentials may take place at various points during a breach. For example, adversaries may attempt to brute force access to [Valid Accounts](https://attack.mitre.org/techniques/T1078) within a victim environment leveraging knowledge gathered from other post-compromise behaviors such as [OS Credential Dumping](https://attack.mitre.org/techniques/T1003), [Account Discovery](https://attack.mitre.org/techniques/T1087), or [Password Policy Discovery](https://attack.mitre.org/techniques/T1201). Adversaries may also combine brute forcing activity with behaviors such as [External Remote Services](https://attack.mitre.org/techniques/T1133) as part of Initial Access.
></details>
>
><details><summary>Detection</summary>
>
> Monitor authentication logs for system and application login failures of [Valid Accounts](https://attack.mitre.org/techniques/T1078). If authentication failures are high, then there may be a brute force attempt to gain access to a system using legitimate credentials. Also monitor for many failed authentication attempts across various accounts that may result from password spraying attempts. It is difficult to detect when hashes are cracked, since this is generally done outside the scope of the target network.
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Command: Command Execution
>-  User Account: User Account Authentication
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1110.004 - Brute Force: Credential Stuffing</strong></summary>
>
><br>
>
>>[T1110.004 MITRE Page](https://attack.mitre.org/techniques/T1110/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use credentials obtained from breach dumps of unrelated accounts to gain access to target accounts through credential overlap. Occasionally, large numbers of username and password pairs are dumped online when a website or service is compromised and the user account credentials accessed. The information may be useful to an adversary attempting to compromise accounts by taking advantage of the tendency for users to use the same passwords across personal and business accounts.
>> 
>> Credential stuffing is a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies.
>> 
>> Typically, management services over commonly used ports are used when stuffing credentials. Commonly targeted services include the following:
>> 
>> * SSH (22/TCP)
>> * Telnet (23/TCP)
>> * FTP (21/TCP)
>> * NetBIOS / SMB / Samba (139/TCP & 445/TCP)
>> * LDAP (389/TCP)
>> * Kerberos (88/TCP)
>> * RDP / Terminal Services (3389/TCP)
>> * HTTP/HTTP Management Services (80/TCP & 443/TCP)
>> * MSSQL (1433/TCP)
>> * Oracle (1521/TCP)
>> * MySQL (3306/TCP)
>> * VNC (5900/TCP)
>> 
>> In addition to management services, adversaries may "target single sign-on (SSO) and cloud-based applications utilizing federated authentication protocols," as well as externally facing email applications, such as Office 365.(Citation: US-CERT TA18-068A 2018)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor authentication logs for system and application login failures of [Valid Accounts](https://attack.mitre.org/techniques/T1078). If authentication failures are high, then there may be a brute force attempt to gain access to a system using legitimate credentials.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1110.002 - Brute Force: Password Cracking</strong></summary>
>
><br>
>
>>[T1110.002 MITRE Page](https://attack.mitre.org/techniques/T1110/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use password cracking to attempt to recover usable credentials, such as plaintext passwords, when credential material such as password hashes are obtained. [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) can be used to obtain password hashes, this may only get an adversary so far when [Pass the Hash](https://attack.mitre.org/techniques/T1550/002) is not an option. Further,  adversaries may leverage [Data from Configuration Repository](https://attack.mitre.org/techniques/T1602) in order to obtain hashed credentials for network devices.(Citation: US-CERT-TA18-106A) 
>> 
>> Techniques to systematically guess the passwords used to compute hashes are available, or the adversary may use a pre-computed rainbow table to crack hashes. Cracking hashes is usually done on adversary-controlled systems outside of the target network.(Citation: Wikipedia Password cracking) The resulting plaintext password resulting from a successfully cracked hash may be used to log into systems, resources, and services in which the account has access.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> It is difficult to detect when hashes are cracked, since this is generally done outside the scope of the target network. Consider focusing efforts on detecting other adversary behavior used to acquire credential materials, such as [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) or [Kerberoasting](https://attack.mitre.org/techniques/T1558/003).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1110.001 - Brute Force: Password Guessing</strong></summary>
>
><br>
>
>>[T1110.001 MITRE Page](https://attack.mitre.org/techniques/T1110/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to systematically guess the password using a repetitive or iterative mechanism. An adversary may guess login credentials without prior knowledge of system or environment passwords during an operation by using a list of common passwords. Password guessing may or may not take into account the target's policies on password complexity or use policies that may lock accounts out after a number of failed attempts.
>> 
>> Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies. (Citation: Cylance Cleaver)
>> 
>> Typically, management services over commonly used ports are used when guessing passwords. Commonly targeted services include the following:
>> 
>> * SSH (22/TCP)
>> * Telnet (23/TCP)
>> * FTP (21/TCP)
>> * NetBIOS / SMB / Samba (139/TCP & 445/TCP)
>> * LDAP (389/TCP)
>> * Kerberos (88/TCP)
>> * RDP / Terminal Services (3389/TCP)
>> * HTTP/HTTP Management Services (80/TCP & 443/TCP)
>> * MSSQL (1433/TCP)
>> * Oracle (1521/TCP)
>> * MySQL (3306/TCP)
>> * VNC (5900/TCP)
>> * SNMP (161/UDP and 162/TCP/UDP)
>> 
>> In addition to management services, adversaries may "target single sign-on (SSO) and cloud-based applications utilizing federated authentication protocols," as well as externally facing email applications, such as Office 365.(Citation: US-CERT TA18-068A 2018). Further, adversaries may abuse network device interfaces (such as `wlanAPI`) to brute force accessible wifi-router(s) via wireless authentication protocols.(Citation: Trend Micro Emotet 2020)
>> 
>> In default environments, LDAP and Kerberos connection attempts are less likely to trigger events over SMB, which creates Windows "logon failure" event ID 4625.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor authentication logs for system and application login failures of [Valid Accounts](https://attack.mitre.org/techniques/T1078). If authentication failures are high, then there may be a brute force attempt to gain access to a system using legitimate credentials.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1110.003 - Brute Force: Password Spraying</strong></summary>
>
><br>
>
>>[T1110.003 MITRE Page](https://attack.mitre.org/techniques/T1110/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials. Password spraying uses one password (e.g. 'Password01'), or a small list of commonly used passwords, that may match the complexity policy of the domain. Logins are attempted with that password against many different accounts on a network to avoid account lockouts that would normally occur when brute forcing a single account with many passwords. (Citation: BlackHillsInfosec Password Spraying)
>> 
>> Typically, management services over commonly used ports are used when password spraying. Commonly targeted services include the following:
>> 
>> * SSH (22/TCP)
>> * Telnet (23/TCP)
>> * FTP (21/TCP)
>> * NetBIOS / SMB / Samba (139/TCP & 445/TCP)
>> * LDAP (389/TCP)
>> * Kerberos (88/TCP)
>> * RDP / Terminal Services (3389/TCP)
>> * HTTP/HTTP Management Services (80/TCP & 443/TCP)
>> * MSSQL (1433/TCP)
>> * Oracle (1521/TCP)
>> * MySQL (3306/TCP)
>> * VNC (5900/TCP)
>> 
>> In addition to management services, adversaries may "target single sign-on (SSO) and cloud-based applications utilizing federated authentication protocols," as well as externally facing email applications, such as Office 365.(Citation: US-CERT TA18-068A 2018)
>> 
>> In default environments, LDAP and Kerberos connection attempts are less likely to trigger events over SMB, which creates Windows "logon failure" event ID 4625.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor authentication logs for system and application login failures of [Valid Accounts](https://attack.mitre.org/techniques/T1078). Specifically, monitor for many failed authentication attempts across various accounts that may result from password spraying attempts.
>> 
>> Consider the following event IDs:(Citation: Trimarc Detecting Password Spraying)
>> 
>> * Domain Controllers: "Audit Logon" (Success & Failure) for event ID 4625.
>> * Domain Controllers: "Audit Kerberos Authentication Service" (Success & Failure) for event ID 4771.
>> * All systems: "Audit Logon" (Success & Failure) for event ID 4648.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1555 - Credentials from Password Stores</summary>

>[T1555 MITRE Page](https://attack.mitre.org/techniques/T1555)
>
><details><summary>Description</summary>
>
> Adversaries may search for common password storage locations to obtain user credentials.(Citation: F-Secure The Dukes) Passwords are stored in several places on a system, depending on the operating system or application holding the credentials. There are also specific applications and services that store passwords to make them easier for users to manage and maintain, such as password managers and cloud secrets vaults. Once credentials are obtained, they can be used to perform lateral movement and access restricted information.
></details>
>
><details><summary>Detection</summary>
>
> Monitor system calls, file read events, and processes for suspicious activity that could indicate searching for a password  or other activity related to performing keyword searches (e.g. password, pwd, login, store, secure, credentials, etc.) in process memory for credentials. File read events should be monitored surrounding known password storage applications.
></details>
>
><details><summary>Data Sources</summary>
>
>- Cloud Service: Cloud Service Enumeration
>-  Command: Command Execution
>-  File: File Access
>-  Process: OS API Execution
>-  Process: Process Access
>-  Process: Process Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1555.006 - Credentials from Password Stores: Cloud Secrets Management Stores</strong></summary>
>
><br>
>
>>[T1555.006 MITRE Page](https://attack.mitre.org/techniques/T1555/006)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may acquire credentials from cloud-native secret management solutions such as AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and Terraform Vault.  
>> 
>> Secrets managers support the secure centralized management of passwords, API keys, and other credential material. Where secrets managers are in use, cloud services can dynamically acquire credentials via API requests rather than accessing secrets insecurely stored in plain text files or environment variables.  
>> 
>> If an adversary is able to gain sufficient privileges in a cloud environment – for example, by obtaining the credentials of high-privileged [Cloud Accounts](https://attack.mitre.org/techniques/T1078/004) or compromising a service that has permission to retrieve secrets – they may be able to request secrets from the secrets manager. This can be accomplished via commands such as `get-secret-value` in AWS, `gcloud secrets describe` in GCP, and `az key vault secret show` in Azure.(Citation: Permiso Scattered Spider 2023)(Citation: Sysdig ScarletEel 2.0 2023)(Citation: AWS Secrets Manager)(Citation: Google Cloud Secrets)(Citation: Microsoft Azure Key Vault)
>> 
>> **Note:** this technique is distinct from [Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005) in that the credentials are being directly requested from the cloud secrets manager, rather than through the medium of the instance metadata API.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Cloud Service: Cloud Service Enumeration
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1555.003 - Credentials from Password Stores: Credentials from Web Browsers</strong></summary>
>
><br>
>
>>[T1555.003 MITRE Page](https://attack.mitre.org/techniques/T1555/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may acquire credentials from web browsers by reading files specific to the target browser.(Citation: Talos Olympic Destroyer 2018) Web browsers commonly save credentials such as website usernames and passwords so that they do not need to be entered manually in the future. Web browsers typically store the credentials in an encrypted format within a credential store; however, methods exist to extract plaintext credentials from web browsers.
>> 
>> For example, on Windows systems, encrypted credentials may be obtained from Google Chrome by reading a database file, <code>AppData\Local\Google\Chrome\User Data\Default\Login Data</code> and executing a SQL query: <code>SELECT action_url, username_value, password_value FROM logins;</code>. The plaintext password can then be obtained by passing the encrypted credentials to the Windows API function <code>CryptUnprotectData</code>, which uses the victim’s cached logon credentials as the decryption key.(Citation: Microsoft CryptUnprotectData April 2018)
>>  
>> Adversaries have executed similar procedures for common web browsers such as FireFox, Safari, Edge, etc.(Citation: Proofpoint Vega Credential Stealer May 2018)(Citation: FireEye HawkEye Malware July 2017) Windows stores Internet Explorer and Microsoft Edge credentials in Credential Lockers managed by the [Windows Credential Manager](https://attack.mitre.org/techniques/T1555/004).
>> 
>> Adversaries may also acquire credentials by searching web browser process memory for patterns that commonly match credentials.(Citation: GitHub Mimikittenz July 2016)
>> 
>> After acquiring credentials from web browsers, adversaries may attempt to recycle the credentials across different systems and/or accounts in order to expand access. This can result in significantly furthering an adversary's objective in cases where credentials gained from web browsers overlap with privileged accounts (e.g. domain administrator).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Identify web browser files that contain credentials such as Google Chrome’s Login Data database file: <code>AppData\Local\Google\Chrome\User Data\Default\Login Data</code>. Monitor file read events of web browser files that contain credentials, especially when the reading process is unrelated to the subject web browser. Monitor process execution logs to include PowerShell Transcription focusing on those that perform a combination of behaviors including reading web browser process memory, utilizing regular expressions, and those that contain numerous keywords for common web applications (Gmail, Twitter, Office365, etc.).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  Process: OS API Execution
>>-  Process: Process Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1555.001 - Credentials from Password Stores: Keychain</strong></summary>
>
><br>
>
>>[T1555.001 MITRE Page](https://attack.mitre.org/techniques/T1555/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may acquire credentials from Keychain. Keychain (or Keychain Services) is the macOS credential management system that stores account names, passwords, private keys, certificates, sensitive application data, payment data, and secure notes. There are three types of Keychains: Login Keychain, System Keychain, and Local Items (iCloud) Keychain. The default Keychain is the Login Keychain, which stores user passwords and information. The System Keychain stores items accessed by the operating system, such as items shared among users on a host. The Local Items (iCloud) Keychain is used for items synced with Apple’s iCloud service. 
>> 
>> Keychains can be viewed and edited through the Keychain Access application or using the command-line utility <code>security</code>. Keychain files are located in <code>~/Library/Keychains/</code>, <code>/Library/Keychains/</code>, and <code>/Network/Library/Keychains/</code>.(Citation: Keychain Services Apple)(Citation: Keychain Decryption Passware)(Citation: OSX Keychain Schaumann)
>> 
>> Adversaries may gather user credentials from Keychain storage/memory. For example, the command <code>security dump-keychain –d</code> will dump all Login Keychain credentials from <code>~/Library/Keychains/login.keychain-db</code>. Adversaries may also directly read Login Keychain credentials from the <code>~/Library/Keychains/login.keychain</code> file. Both methods require a password, where the default password for the Login Keychain is the current user’s password to login to the macOS host.(Citation: External to DA, the OS X Way)(Citation: Empire Keychain Decrypt)  
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Unlocking the keychain and using passwords from it is a very common process, so there is likely to be a lot of noise in any detection technique. Monitoring of system calls to the keychain can help determine if there is a suspicious process trying to access it.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  Process: OS API Execution
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1555.005 - Credentials from Password Stores: Password Managers</strong></summary>
>
><br>
>
>>[T1555.005 MITRE Page](https://attack.mitre.org/techniques/T1555/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may acquire user credentials from third-party password managers.(Citation: ise Password Manager February 2019) Password managers are applications designed to store user credentials, normally in an encrypted database. Credentials are typically accessible after a user provides a master password that unlocks the database. After the database is unlocked, these credentials may be copied to memory. These databases can be stored as files on disk.(Citation: ise Password Manager February 2019)
>> 
>> Adversaries may acquire user credentials from password managers by extracting the master password and/or plain-text credentials from memory.(Citation: FoxIT Wocao December 2019)(Citation: Github KeeThief) Adversaries may extract credentials from memory via [Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212).(Citation: NVD CVE-2019-3610)
>>  Adversaries may also try brute forcing via [Password Guessing](https://attack.mitre.org/techniques/T1110/001) to obtain the master password of a password manager.(Citation: Cyberreason Anchor December 2019)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Consider monitoring API calls, file read events, and processes for suspicious activity that could indicate searching in process memory of password managers. 
>> 
>> Consider monitoring file reads surrounding known password manager applications.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  Process: OS API Execution
>>-  Process: Process Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1555.002 - Credentials from Password Stores: Securityd Memory</strong></summary>
>
><br>
>
>>[T1555.002 MITRE Page](https://attack.mitre.org/techniques/T1555/002)
>>
>><details><summary>Description</summary>
>>
>> An adversary with root access may gather credentials by reading `securityd`’s memory. `securityd` is a service/daemon responsible for implementing security protocols such as encryption and authorization.(Citation: Apple Dev SecurityD) A privileged adversary may be able to scan through `securityd`'s memory to find the correct sequence of keys to decrypt the user’s logon keychain. This may provide the adversary with various plaintext passwords, such as those for users, WiFi, mail, browsers, certificates, secure notes, etc.(Citation: OS X Keychain)(Citation: OSX Keydnap malware)
>> 
>> In OS X prior to El Capitan, users with root access can read plaintext keychain passwords of logged-in users because Apple’s keychain implementation allows these credentials to be cached so that users are not repeatedly prompted for passwords.(Citation: OS X Keychain)(Citation: External to DA, the OS X Way) Apple’s `securityd` utility takes the user’s logon password, encrypts it with PBKDF2, and stores this master key in memory. Apple also uses a set of keys and algorithms to encrypt the user’s password, but once the master key is found, an adversary need only iterate over the other values to unlock the final password.(Citation: OS X Keychain)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor processes and command-line arguments for activity surrounded users searching for credentials or using automated tools to scan memory for passwords.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  Process: Process Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1555.004 - Credentials from Password Stores: Windows Credential Manager</strong></summary>
>
><br>
>
>>[T1555.004 MITRE Page](https://attack.mitre.org/techniques/T1555/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may acquire credentials from the Windows Credential Manager. The Credential Manager stores credentials for signing into websites, applications, and/or devices that request authentication through NTLM or Kerberos in Credential Lockers (previously known as Windows Vaults).(Citation: Microsoft Credential Manager store)(Citation: Microsoft Credential Locker)
>> 
>> The Windows Credential Manager separates website credentials from application or network credentials in two lockers. As part of [Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003), Internet Explorer and Microsoft Edge website credentials are managed by the Credential Manager and are stored in the Web Credentials locker. Application and network credentials are stored in the Windows Credentials locker.
>> 
>> Credential Lockers store credentials in encrypted `.vcrd` files, located under `%Systemdrive%\Users\\[Username]\AppData\Local\Microsoft\\[Vault/Credentials]\`. The encryption key can be found in a file named <code>Policy.vpol</code>, typically located in the same folder as the credentials.(Citation: passcape Windows Vault)(Citation: Malwarebytes The Windows Vault)
>> 
>> Adversaries may list credentials managed by the Windows Credential Manager through several mechanisms. <code>vaultcmd.exe</code> is a native Windows executable that can be used to enumerate credentials stored in the Credential Locker through a command-line interface. Adversaries may also gather credentials by directly reading files located inside of the Credential Lockers. Windows APIs, such as <code>CredEnumerateA</code>, may also be absued to list credentials managed by the Credential Manager.(Citation: Microsoft CredEnumerate)(Citation: Delpy Mimikatz Crendential Manager)
>> 
>> Adversaries may also obtain credentials from credential backups. Credential backups and restorations may be performed by running <code>rundll32.exe keymgr.dll KRShowKeyMgr</code> then selecting the “Back up...” button on the “Stored User Names and Passwords” GUI.
>> 
>> Password recovery tools may also obtain plain text passwords from the Credential Manager.(Citation: Malwarebytes The Windows Vault)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor process and command-line parameters of <code>vaultcmd.exe</code> for suspicious activity, such as listing credentials from the Windows Credentials locker (i.e., <code>vaultcmd /listcreds:“Windows Credentials”</code>).(Citation: Malwarebytes The Windows Vault)
>> 
>> Consider monitoring API calls such as <code>CredEnumerateA</code> that may list credentials from the Windows Credential Manager.(Citation: Microsoft CredEnumerate)(Citation: Delpy Mimikatz Crendential Manager)
>> 
>> Consider monitoring file reads to Vault locations, <code>%Systemdrive%\Users\\[Username]\AppData\Local\Microsoft\\[Vault/Credentials]\</code>, for suspicious activity.(Citation: Malwarebytes The Windows Vault)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  Process: OS API Execution
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1212 - Exploitation for Credential Access</summary>

>[T1212 MITRE Page](https://attack.mitre.org/techniques/T1212)
>
><details><summary>Description</summary>
>
> Adversaries may exploit software vulnerabilities in an attempt to collect credentials. Exploitation of a software vulnerability occurs when an adversary takes advantage of a programming error in a program, service, or within the operating system software or kernel itself to execute adversary-controlled code. 
> 
> Credentialing and authentication mechanisms may be targeted for exploitation by adversaries as a means to gain access to useful credentials or circumvent the process to gain authenticated access to systems. One example of this is `MS14-068`, which targets Kerberos and can be used to forge Kerberos tickets using domain user permissions.(Citation: Technet MS14-068)(Citation: ADSecurity Detecting Forged Tickets) Another example of this is replay attacks, in which the adversary intercepts data packets sent between parties and then later replays these packets. If services don't properly validate authentication requests, these replayed packets may allow an adversary to impersonate one of the parties and gain unauthorized access or privileges.(Citation: Bugcrowd Replay Attack)(Citation: Comparitech Replay Attack)(Citation: Microsoft Midnight Blizzard Replay Attack)
> 
> Such exploitation has been demonstrated in cloud environments as well. For example, adversaries have exploited vulnerabilities in public cloud infrastructure that allowed for unintended authentication token creation and renewal.(Citation: Storm-0558 techniques for unauthorized email access)
> 
> Exploitation for credential access may also result in Privilege Escalation depending on the process targeted or credentials obtained.
></details>
>
><details><summary>Detection</summary>
>
> Detecting software exploitation may be difficult depending on the tools available. Software exploits may not always succeed or may cause the exploited process to become unstable or crash. Also look for behavior on the system that might indicate successful compromise, such as abnormal behavior of processes. Credential resources obtained through exploitation may be detectable in use if they are not normally used or seen.
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Process: Process Creation
>-  User Account: User Account Authentication
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1187 - Forced Authentication</summary>

>[T1187 MITRE Page](https://attack.mitre.org/techniques/T1187)
>
><details><summary>Description</summary>
>
> Adversaries may gather credential material by invoking or forcing a user to automatically provide authentication information through a mechanism in which they can intercept.
> 
> The Server Message Block (SMB) protocol is commonly used in Windows networks for authentication and communication between systems for access to resources and file sharing. When a Windows system attempts to connect to an SMB resource it will automatically attempt to authenticate and send credential information for the current user to the remote system. (Citation: Wikipedia Server Message Block) This behavior is typical in enterprise environments so that users do not need to enter credentials to access network resources.
> 
> Web Distributed Authoring and Versioning (WebDAV) is also typically used by Windows systems as a backup protocol when SMB is blocked or fails. WebDAV is an extension of HTTP and will typically operate over TCP ports 80 and 443. (Citation: Didier Stevens WebDAV Traffic) (Citation: Microsoft Managing WebDAV Security)
> 
> Adversaries may take advantage of this behavior to gain access to user account hashes through forced SMB/WebDAV authentication. An adversary can send an attachment to a user through spearphishing that contains a resource link to an external server controlled by the adversary (i.e. [Template Injection](https://attack.mitre.org/techniques/T1221)), or place a specially crafted file on navigation path for privileged accounts (e.g. .SCF file placed on desktop) or on a publicly accessible share to be accessed by victim(s). When the user's system accesses the untrusted resource it will attempt authentication and send information, including the user's hashed credentials, over SMB to the adversary controlled server. (Citation: GitHub Hashjacking) With access to the credential hash, an adversary can perform off-line [Brute Force](https://attack.mitre.org/techniques/T1110) cracking to gain access to plaintext credentials. (Citation: Cylance Redirect to SMB)
> 
> There are several different ways this can occur. (Citation: Osanda Stealing NetNTLM Hashes) Some specifics from in-the-wild use include:
> 
> * A spearphishing attachment containing a document with a resource that is automatically loaded when the document is opened (i.e. [Template Injection](https://attack.mitre.org/techniques/T1221)). The document can include, for example, a request similar to <code>file[:]//[remote address]/Normal.dotm</code> to trigger the SMB request. (Citation: US-CERT APT Energy Oct 2017)
> * A modified .LNK or .SCF file with the icon filename pointing to an external reference such as <code>\\[remote address]\pic.png</code> that will force the system to load the resource when the icon is rendered to repeatedly gather credentials. (Citation: US-CERT APT Energy Oct 2017)
></details>
>
><details><summary>Detection</summary>
>
> Monitor for SMB traffic on TCP ports 139, 445 and UDP port 137 and WebDAV traffic attempting to exit the network to unknown external systems. If attempts are detected, then investigate endpoint data sources to find the root cause. For internal traffic, monitor the workstation-to-workstation unusual (vs. baseline) SMB traffic. For many networks there should not be any, but it depends on how systems on the network are configured and where resources are located.
> 
> Monitor creation and modification of .LNK, .SCF, or any other files on systems and within virtual environments that contain resources that point to external network resources as these could be used to gather credentials when the files are rendered. (Citation: US-CERT APT Energy Oct 2017)
></details>
>
><details><summary>Data Sources</summary>
>
>- File: File Access
>-  File: File Creation
>-  File: File Modification
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1606 - Forge Web Credentials</summary>

>[T1606 MITRE Page](https://attack.mitre.org/techniques/T1606)
>
><details><summary>Description</summary>
>
> Adversaries may forge credential materials that can be used to gain access to web applications or Internet services. Web applications and services (hosted in cloud SaaS environments or on-premise servers) often use session cookies, tokens, or other materials to authenticate and authorize user access.
> 
> Adversaries may generate these credential materials in order to gain access to web resources. This differs from [Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539), [Steal Application Access Token](https://attack.mitre.org/techniques/T1528), and other similar behaviors in that the credentials are new and forged by the adversary, rather than stolen or intercepted from legitimate users.
> 
> The generation of web credentials often requires secret values, such as passwords, [Private Keys](https://attack.mitre.org/techniques/T1552/004), or other cryptographic seed values.(Citation: GitHub AWS-ADFS-Credential-Generator) Adversaries may also forge tokens by taking advantage of features such as the `AssumeRole` and `GetFederationToken` APIs in AWS, which allow users to request temporary security credentials (i.e., [Temporary Elevated Cloud Access](https://attack.mitre.org/techniques/T1548/005)), or the `zmprov gdpak` command in Zimbra, which generates a pre-authentication key that can be used to generate tokens for any user in the domain.(Citation: AWS Temporary Security Credentials)(Citation: Zimbra Preauth)
> 
> Once forged, adversaries may use these web credentials to access resources (ex: [Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550)), which may bypass multi-factor and other authentication protection mechanisms.(Citation: Pass The Cookie)(Citation: Unit 42 Mac Crypto Cookies January 2019)(Citation: Microsoft SolarWinds Customer Guidance)  
></details>
>
><details><summary>Detection</summary>
>
> Monitor for anomalous authentication activity, such as logons or other user session activity associated with unknown accounts. Monitor for unexpected and abnormal access to resources, including access of websites and cloud-based applications by the same user in different locations or by different systems that do not match expected configurations.
></details>
>
><details><summary>Data Sources</summary>
>
>- Logon Session: Logon Session Creation
>-  Web Credential: Web Credential Creation
>-  Web Credential: Web Credential Usage
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1606.002 - Forge Web Credentials: SAML Tokens</strong></summary>
>
><br>
>
>>[T1606.002 MITRE Page](https://attack.mitre.org/techniques/T1606/002)
>>
>><details><summary>Description</summary>
>>
>> An adversary may forge SAML tokens with any permissions claims and lifetimes if they possess a valid SAML token-signing certificate.(Citation: Microsoft SolarWinds Steps) The default lifetime of a SAML token is one hour, but the validity period can be specified in the <code>NotOnOrAfter</code> value of the <code>conditions ...</code> element in a token. This value can be changed using the <code>AccessTokenLifetime</code> in a <code>LifetimeTokenPolicy</code>.(Citation: Microsoft SAML Token Lifetimes) Forged SAML tokens enable adversaries to authenticate across services that use SAML 2.0 as an SSO (single sign-on) mechanism.(Citation: Cyberark Golden SAML)
>> 
>> An adversary may utilize [Private Keys](https://attack.mitre.org/techniques/T1552/004) to compromise an organization's token-signing certificate to create forged SAML tokens. If the adversary has sufficient permissions to establish a new federation trust with their own Active Directory Federation Services (AD FS) server, they may instead generate their own trusted token-signing certificate.(Citation: Microsoft SolarWinds Customer Guidance) This differs from [Steal Application Access Token](https://attack.mitre.org/techniques/T1528) and other similar behaviors in that the tokens are new and forged by the adversary, rather than stolen or intercepted from legitimate users.
>> 
>> An adversary may gain administrative Entra ID privileges if a SAML token is forged which claims to represent a highly privileged account. This may lead to [Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550), which may bypass multi-factor and other authentication protection mechanisms.(Citation: Microsoft SolarWinds Customer Guidance)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> This technique may be difficult to detect as SAML tokens are signed by a trusted certificate. The forging process may not be detectable since it is likely to happen outside of a defender's visibility, but subsequent usage of the forged token may be seen. Monitor for anomalous logins using SAML tokens created by a compromised or adversary generated token-signing certificate. These logins may occur on any on-premises resources as well as from any cloud environment that trusts the certificate.(Citation: Microsoft SolarWinds Customer Guidance) Search for logins to service providers using SAML SSO which do not have corresponding 4769, 1200, and 1202 events in the Domain.(Citation: Sygnia Golden SAML)
>> 
>> Consider modifying SAML responses to include custom elements for each service provider. Monitor these custom elements in service provider access logs to detect any anomalous requests.(Citation: Sygnia Golden SAML)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Logon Session: Logon Session Creation
>>-  Logon Session: Logon Session Metadata
>>-  Process: Process Creation
>>-  User Account: User Account Authentication
>>-  Web Credential: Web Credential Creation
>>-  Web Credential: Web Credential Usage
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1606.001 - Forge Web Credentials: Web Cookies</strong></summary>
>
><br>
>
>>[T1606.001 MITRE Page](https://attack.mitre.org/techniques/T1606/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may forge web cookies that can be used to gain access to web applications or Internet services. Web applications and services (hosted in cloud SaaS environments or on-premise servers) often use session cookies to authenticate and authorize user access.
>> 
>> Adversaries may generate these cookies in order to gain access to web resources. This differs from [Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539) and other similar behaviors in that the cookies are new and forged by the adversary, rather than stolen or intercepted from legitimate users. Most common web applications have standardized and documented cookie values that can be generated using provided tools or interfaces.(Citation: Pass The Cookie) The generation of web cookies often requires secret values, such as passwords, [Private Keys](https://attack.mitre.org/techniques/T1552/004), or other cryptographic seed values.
>> 
>> Once forged, adversaries may use these web cookies to access resources ([Web Session Cookie](https://attack.mitre.org/techniques/T1550/004)), which may bypass multi-factor and other authentication protection mechanisms.(Citation: Volexity SolarWinds)(Citation: Pass The Cookie)(Citation: Unit 42 Mac Crypto Cookies January 2019)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for anomalous authentication activity, such as logons or other user session activity associated with unknown accounts. Monitor for unexpected and abnormal access to resources, including access of websites and cloud-based applications by the same user in different locations or by different systems that do not match expected configurations.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Logon Session: Logon Session Creation
>>-  Web Credential: Web Credential Usage
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1056 - Input Capture</summary>

>[T1056 MITRE Page](https://attack.mitre.org/techniques/T1056)
>
><details><summary>Description</summary>
>
> Adversaries may use methods of capturing user input to obtain credentials or collect information. During normal system usage, users often provide credentials to various different locations, such as login pages/portals or system dialog boxes. Input capture mechanisms may be transparent to the user (e.g. [Credential API Hooking](https://attack.mitre.org/techniques/T1056/004)) or rely on deceiving the user into providing input into what they believe to be a genuine service (e.g. [Web Portal Capture](https://attack.mitre.org/techniques/T1056/003)).
></details>
>
><details><summary>Detection</summary>
>
> Detection may vary depending on how input is captured but may include monitoring for certain Windows API calls (e.g. `SetWindowsHook`, `GetKeyState`, and `GetAsyncKeyState`)(Citation: Adventures of a Keystroke), monitoring for malicious instances of [Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059), and ensuring no unauthorized drivers or kernel modules that could indicate keylogging or API hooking are present.
></details>
>
><details><summary>Data Sources</summary>
>
>- Command: Command Execution
>-  Driver: Driver Load
>-  File: File Creation
>-  File: File Modification
>-  Module: Module Load
>-  Process: OS API Execution
>-  Process: Process Creation
>-  Process: Process Metadata
>-  Windows Registry: Windows Registry Key Modification
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1056.004 - Input Capture: Credential API Hooking</strong></summary>
>
><br>
>
>>[T1056.004 MITRE Page](https://attack.mitre.org/techniques/T1056/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may hook into Windows application programming interface (API) functions and Linux system functions to collect user credentials. Malicious hooking mechanisms may capture API or function calls that include parameters that reveal user authentication credentials.(Citation: Microsoft TrojanSpy:Win32/Ursnif.gen!I Sept 2017) Unlike [Keylogging](https://attack.mitre.org/techniques/T1056/001), this technique focuses specifically on API functions that include parameters that reveal user credentials. 
>> 
>> In Windows, hooking involves redirecting calls to these functions and can be implemented via:
>> 
>> * **Hooks procedures**, which intercept and execute designated code in response to events such as messages, keystrokes, and mouse inputs.(Citation: Microsoft Hook Overview)(Citation: Elastic Process Injection July 2017)
>> * **Import address table (IAT) hooking**, which use modifications to a process’s IAT, where pointers to imported API functions are stored.(Citation: Elastic Process Injection July 2017)(Citation: Adlice Software IAT Hooks Oct 2014)(Citation: MWRInfoSecurity Dynamic Hooking 2015)
>> * **Inline hooking**, which overwrites the first bytes in an API function to redirect code flow.(Citation: Elastic Process Injection July 2017)(Citation: HighTech Bridge Inline Hooking Sept 2011)(Citation: MWRInfoSecurity Dynamic Hooking 2015)
>> 
>> In Linux and macOS, adversaries may hook into system functions via the `LD_PRELOAD` (Linux) or `DYLD_INSERT_LIBRARIES` (macOS) environment variables, which enables loading shared libraries into a program’s address space. For example, an adversary may capture credentials by hooking into the `libc read` function leveraged by SSH or SCP.(Citation: Intezer Symbiote 2022)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for calls to the `SetWindowsHookEx` and `SetWinEventHook` functions, which install a hook procedure.(Citation: Microsoft Hook Overview)(Citation: Volatility Detecting Hooks Sept 2012) Also consider analyzing hook chains (which hold pointers to hook procedures for each type of hook) using tools(Citation: Volatility Detecting Hooks Sept 2012)(Citation: PreKageo Winhook Jul 2011)(Citation: Jay GetHooks Sept 2011) or by programmatically examining internal kernel structures.(Citation: Zairon Hooking Dec 2006)(Citation: EyeofRa Detecting Hooking June 2017)
>> 
>> Rootkits detectors(Citation: GMER Rootkits) can also be used to monitor for various types of hooking activity.
>> 
>> Verify integrity of live processes by comparing code in memory to that of corresponding static binaries, specifically checking for jumps and other instructions that redirect code flow. Also consider taking snapshots of newly started processes(Citation: Microsoft Process Snapshot) to compare the in-memory IAT to the real addresses of the referenced functions.(Citation: StackExchange Hooks Jul 2012)(Citation: Adlice Software IAT Hooks Oct 2014)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Creation
>>-  File: File Modification
>>-  Module: Module Load
>>-  Process: OS API Execution
>>-  Process: Process Metadata
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1056.002 - Input Capture: GUI Input Capture</strong></summary>
>
><br>
>
>>[T1056.002 MITRE Page](https://attack.mitre.org/techniques/T1056/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may mimic common operating system GUI components to prompt users for credentials with a seemingly legitimate prompt. When programs are executed that need additional privileges than are present in the current user context, it is common for the operating system to prompt the user for proper credentials to authorize the elevated privileges for the task (ex: [Bypass User Account Control](https://attack.mitre.org/techniques/T1548/002)).
>> 
>> Adversaries may mimic this functionality to prompt users for credentials with a seemingly legitimate prompt for a number of reasons that mimic normal usage, such as a fake installer requiring additional access or a fake malware removal suite.(Citation: OSX Malware Exploits MacKeeper) This type of prompt can be used to collect credentials via various languages such as [AppleScript](https://attack.mitre.org/techniques/T1059/002)(Citation: LogRhythm Do You Trust Oct 2014)(Citation: OSX Keydnap malware)(Citation: Spoofing credential dialogs) and [PowerShell](https://attack.mitre.org/techniques/T1059/001).(Citation: LogRhythm Do You Trust Oct 2014)(Citation: Enigma Phishing for Credentials Jan 2015)(Citation: Spoofing credential dialogs) On Linux systems adversaries may launch dialog boxes prompting users for credentials from malicious shell scripts or the command line (i.e. [Unix Shell](https://attack.mitre.org/techniques/T1059/004)).(Citation: Spoofing credential dialogs)
>> 
>> Adversaries may also mimic common software authentication requests, such as those from browsers or email clients. This may also be paired with user activity monitoring (i.e., [Browser Information Discovery](https://attack.mitre.org/techniques/T1217) and/or [Application Window Discovery](https://attack.mitre.org/techniques/T1010)) to spoof prompts when users are naturally accessing sensitive sites/data.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor process execution for unusual programs as well as malicious instances of [Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059) that could be used to prompt users for credentials. For example, command/script history including abnormal parameters (such as requests for credentials and/or strings related to creating password prompts) may be malicious.(Citation: Spoofing credential dialogs) 
>> 
>> Inspect and scrutinize input prompts for indicators of illegitimacy, such as non-traditional banners, text, timing, and/or sources. 
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  Process: Process Creation
>>-  Script: Script Execution
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1056.001 - Input Capture: Keylogging</strong></summary>
>
><br>
>
>>[T1056.001 MITRE Page](https://attack.mitre.org/techniques/T1056/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may log user keystrokes to intercept credentials as the user types them. Keylogging is likely to be used to acquire credentials for new access opportunities when [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) efforts are not effective, and may require an adversary to intercept keystrokes on a system for a substantial period of time before credentials can be successfully captured. In order to increase the likelihood of capturing credentials quickly, an adversary may also perform actions such as clearing browser cookies to force users to reauthenticate to systems.(Citation: Talos Kimsuky Nov 2021)
>> 
>> Keylogging is the most prevalent type of input capture, with many different ways of intercepting keystrokes.(Citation: Adventures of a Keystroke) Some methods include:
>> 
>> * Hooking API callbacks used for processing keystrokes. Unlike [Credential API Hooking](https://attack.mitre.org/techniques/T1056/004), this focuses solely on API functions intended for processing keystroke data.
>> * Reading raw keystroke data from the hardware buffer.
>> * Windows Registry modifications.
>> * Custom drivers.
>> * [Modify System Image](https://attack.mitre.org/techniques/T1601) may provide adversaries with hooks into the operating system of network devices to read raw keystrokes for login sessions.(Citation: Cisco Blog Legacy Device Attacks) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Keyloggers may take many forms, possibly involving modification to the Registry and installation of a driver, setting a hook, or polling to intercept keystrokes. Commonly used API calls include `SetWindowsHook`, `GetKeyState`, and `GetAsyncKeyState`.(Citation: Adventures of a Keystroke) Monitor the Registry and file system for such changes, monitor driver installs, and look for common keylogging API calls. API calls alone are not an indicator of keylogging, but may provide behavioral data that is useful when combined with other information such as new files written to disk and unusual processes.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Driver: Driver Load
>>-  Process: OS API Execution
>>-  Windows Registry: Windows Registry Key Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1056.003 - Input Capture: Web Portal Capture</strong></summary>
>
><br>
>
>>[T1056.003 MITRE Page](https://attack.mitre.org/techniques/T1056/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may install code on externally facing portals, such as a VPN login page, to capture and transmit credentials of users who attempt to log into the service. For example, a compromised login page may log provided user credentials before logging the user in to the service.
>> 
>> This variation on input capture may be conducted post-compromise using legitimate administrative access as a backup measure to maintain network access through [External Remote Services](https://attack.mitre.org/techniques/T1133) and [Valid Accounts](https://attack.mitre.org/techniques/T1078) or as part of the initial compromise by exploitation of the externally facing web service.(Citation: Volexity Virtual Private Keylogging)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> File monitoring may be used to detect changes to files in the Web directory for organization login pages that do not match with authorized updates to the Web server's content.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1556 - Modify Authentication Process</summary>

>[T1556 MITRE Page](https://attack.mitre.org/techniques/T1556)
>
><details><summary>Description</summary>
>
> Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. The authentication process is handled by mechanisms, such as the Local Security Authentication Server (LSASS) process and the Security Accounts Manager (SAM) on Windows, pluggable authentication modules (PAM) on Unix-based systems, and authorization plugins on MacOS systems, responsible for gathering, storing, and validating credentials. By modifying an authentication process, an adversary may be able to authenticate to a service or system without using [Valid Accounts](https://attack.mitre.org/techniques/T1078).
> 
> Adversaries may maliciously modify a part of this process to either reveal credentials or bypass authentication mechanisms. Compromised credentials or access may be used to bypass access controls placed on various resources on systems within the network and may even be used for persistent access to remote systems and externally available services, such as VPNs, Outlook Web Access and remote desktop.
></details>
>
><details><summary>Detection</summary>
>
> Monitor for new, unfamiliar DLL files written to a domain controller and/or local computer. Monitor for changes to Registry entries for password filters (ex: <code>HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages</code>) and correlate then investigate the DLL files these files reference. 
> 
> Password filters will also show up as an autorun and loaded DLL in lsass.exe.(Citation: Clymb3r Function Hook Passwords Sept 2013)
> 
> Monitor for calls to <code>OpenProcess</code> that can be used to manipulate lsass.exe running on a domain controller as well as for malicious modifications to functions exported from authentication-related system DLLs (such as cryptdll.dll and samsrv.dll).(Citation: Dell Skeleton) 
> 
> Monitor PAM configuration and module paths (ex: <code>/etc/pam.d/</code>) for changes. Use system-integrity tools such as AIDE and monitoring tools such as auditd to monitor PAM files.
> 
> Monitor for suspicious additions to the /Library/Security/SecurityAgentPlugins directory.(Citation: Xorrior Authorization Plugins)
> 
> Configure robust, consistent account activity audit policies across the enterprise and with externally accessible services. (Citation: TechNet Audit Policy) Look for suspicious account behavior across systems that share accounts, either user, admin, or service accounts. Examples: one account logged into multiple systems simultaneously; multiple accounts logged into the same machine simultaneously; accounts logged in at odd times or outside of business hours. Activity may be from interactive login sessions or process ownership from accounts being used to execute binaries on a remote system as a particular account. Correlate other security systems with login information (e.g., a user has an active login session but has not entered the building or does not have VPN access).
> 
> Monitor property changes in Group Policy that manage authentication mechanisms (i.e. [Group Policy Modification](https://attack.mitre.org/techniques/T1484/001)). The <code>Store passwords using reversible encryption</code> configuration should be set to Disabled. Additionally, monitor and/or block suspicious command/script execution of <code>-AllowReversiblePasswordEncryption $true</code>, <code>Set-ADUser</code> and <code>Set-ADAccountControl</code>. Finally, monitor Fine-Grained Password Policies and regularly audit user accounts and group settings.(Citation: dump_pwd_dcsync)
></details>
>
><details><summary>Data Sources</summary>
>
>- Active Directory: Active Directory Object Modification
>-  Application Log: Application Log Content
>-  Cloud Service: Cloud Service Modification
>-  File: File Creation
>-  File: File Modification
>-  Logon Session: Logon Session Creation
>-  Module: Module Load
>-  Process: OS API Execution
>-  Process: Process Access
>-  User Account: User Account Authentication
>-  User Account: User Account Modification
>-  Windows Registry: Windows Registry Key Creation
>-  Windows Registry: Windows Registry Key Modification
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1556.009 - Modify Authentication Process: Conditional Access Policies</strong></summary>
>
><br>
>
>>[T1556.009 MITRE Page](https://attack.mitre.org/techniques/T1556/009)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may disable or modify conditional access policies to enable persistent access to compromised accounts. Conditional access policies are additional verifications used by identity providers and identity and access management systems to determine whether a user should be granted access to a resource.
>> 
>> For example, in Entra ID, Okta, and JumpCloud, users can be denied access to applications based on their IP address, device enrollment status, and use of multi-factor authentication.(Citation: Microsoft Conditional Access)(Citation: JumpCloud Conditional Access Policies)(Citation: Okta Conditional Access Policies) In some cases, identity providers may also support the use of risk-based metrics to deny sign-ins based on a variety of indicators. In AWS and GCP, IAM policies can contain `condition` attributes that verify arbitrary constraints such as the source IP, the date the request was made, and the nature of the resources or regions being requested.(Citation: AWS IAM Conditions)(Citation: GCP IAM Conditions) These measures help to prevent compromised credentials from resulting in unauthorized access to data or resources, as well as limit user permissions to only those required. 
>> 
>> By modifying conditional access policies, such as adding additional trusted IP ranges, removing [Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006) requirements, or allowing additional [Unused/Unsupported Cloud Regions](https://attack.mitre.org/techniques/T1535), adversaries may be able to ensure persistent access to accounts and circumvent defensive measures.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Object Modification
>>-  Cloud Service: Cloud Service Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.001 - Modify Authentication Process: Domain Controller Authentication</strong></summary>
>
><br>
>
>>[T1556.001 MITRE Page](https://attack.mitre.org/techniques/T1556/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may patch the authentication process on a domain controller to bypass the typical authentication mechanisms and enable access to accounts. 
>> 
>> Malware may be used to inject false credentials into the authentication process on a domain controller with the intent of creating a backdoor used to access any user’s account and/or credentials (ex: [Skeleton Key](https://attack.mitre.org/software/S0007)). Skeleton key works through a patch on an enterprise domain controller authentication process (LSASS) with credentials that adversaries may use to bypass the standard authentication system. Once patched, an adversary can use the injected password to successfully authenticate as any domain user account (until the the skeleton key is erased from memory by a reboot of the domain controller). Authenticated access may enable unfettered access to hosts and/or resources within single-factor authentication environments.(Citation: Dell Skeleton)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for calls to <code>OpenProcess</code> that can be used to manipulate lsass.exe running on a domain controller as well as for malicious modifications to functions exported from authentication-related system DLLs (such as cryptdll.dll and samsrv.dll).(Citation: Dell Skeleton)
>> 
>> Configure robust, consistent account activity audit policies across the enterprise and with externally accessible services.(Citation: TechNet Audit Policy) Look for suspicious account behavior across systems that share accounts, either user, admin, or service accounts. Examples: one account logged into multiple systems simultaneously; multiple accounts logged into the same machine simultaneously; accounts logged in at odd times or outside of business hours. Activity may be from interactive login sessions or process ownership from accounts being used to execute binaries on a remote system as a particular account. Correlate other security systems with login information (e.g. a user has an active login session but has not entered the building or does not have VPN access). 
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Modification
>>-  Logon Session: Logon Session Creation
>>-  Process: OS API Execution
>>-  Process: Process Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.007 - Modify Authentication Process: Hybrid Identity</strong></summary>
>
><br>
>
>>[T1556.007 MITRE Page](https://attack.mitre.org/techniques/T1556/007)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may patch, modify, or otherwise backdoor cloud authentication processes that are tied to on-premises user identities in order to bypass typical authentication mechanisms, access credentials, and enable persistent access to accounts.  
>> 
>> Many organizations maintain hybrid user and device identities that are shared between on-premises and cloud-based environments. These can be maintained in a number of ways. For example, Microsoft Entra ID includes three options for synchronizing identities between Active Directory and Entra ID(Citation: Azure AD Hybrid Identity):
>> 
>> * Password Hash Synchronization (PHS), in which a privileged on-premises account synchronizes user password hashes between Active Directory and Entra ID, allowing authentication to Entra ID to take place entirely in the cloud 
>> * Pass Through Authentication (PTA), in which Entra ID authentication attempts are forwarded to an on-premises PTA agent, which validates the credentials against Active Directory 
>> * Active Directory Federation Services (AD FS), in which a trust relationship is established between Active Directory and Entra ID 
>> 
>> AD FS can also be used with other SaaS and cloud platforms such as AWS and GCP, which will hand off the authentication process to AD FS and receive a token containing the hybrid users’ identity and privileges. 
>> 
>> By modifying authentication processes tied to hybrid identities, an adversary may be able to establish persistent privileged access to cloud resources. For example, adversaries who compromise an on-premises server running a PTA agent may inject a malicious DLL into the `AzureADConnectAuthenticationAgentService` process that authorizes all attempts to authenticate to Entra ID, as well as records user credentials.(Citation: Azure AD Connect for Read Teamers)(Citation: AADInternals Azure AD On-Prem to Cloud) In environments using AD FS, an adversary may edit the `Microsoft.IdentityServer.Servicehost` configuration file to load a malicious DLL that generates authentication tokens for any user with any set of claims, thereby bypassing multi-factor authentication and defined AD FS policies.(Citation: MagicWeb)
>> 
>> In some cases, adversaries may be able to modify the hybrid identity authentication process from the cloud. For example, adversaries who compromise a Global Administrator account in an Entra ID tenant may be able to register a new PTA agent via the web console, similarly allowing them to harvest credentials and log into the Entra ID environment as any user.(Citation: Mandiant Azure AD Backdoors)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>>-  File: File Modification
>>-  Logon Session: Logon Session Creation
>>-  Module: Module Load
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.006 - Modify Authentication Process: Multi-Factor Authentication</strong></summary>
>
><br>
>
>>[T1556.006 MITRE Page](https://attack.mitre.org/techniques/T1556/006)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may disable or modify multi-factor authentication (MFA) mechanisms to enable persistent access to compromised accounts.
>> 
>> Once adversaries have gained access to a network by either compromising an account lacking MFA or by employing an MFA bypass method such as [Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621), adversaries may leverage their access to modify or completely disable MFA defenses. This can be accomplished by abusing legitimate features, such as excluding users from Azure AD Conditional Access Policies, registering a new yet vulnerable/adversary-controlled MFA method, or by manually patching MFA programs and configuration files to bypass expected functionality.(Citation: Mandiant APT42)(Citation: Azure AD Conditional Access Exclusions)
>> 
>> For example, modifying the Windows hosts file (`C:\windows\system32\drivers\etc\hosts`) to redirect MFA calls to localhost instead of an MFA server may cause the MFA process to fail. If a "fail open" policy is in place, any otherwise successful authentication attempt may be granted access without enforcing MFA. (Citation: Russians Exploit Default MFA Protocol - CISA March 2022) 
>> 
>> Depending on the scope, goals, and privileges of the adversary, MFA defenses may be disabled for individual accounts or for all accounts tied to a larger group, such as all domain accounts in a victim's network environment.(Citation: Russians Exploit Default MFA Protocol - CISA March 2022) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Object Modification
>>-  Application Log: Application Log Content
>>-  Logon Session: Logon Session Creation
>>-  User Account: User Account Authentication
>>-  User Account: User Account Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.004 - Modify Authentication Process: Network Device Authentication</strong></summary>
>
><br>
>
>>[T1556.004 MITRE Page](https://attack.mitre.org/techniques/T1556/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use [Patch System Image](https://attack.mitre.org/techniques/T1601/001) to hard code a password in the operating system, thus bypassing of native authentication mechanisms for local accounts on network devices.
>> 
>> [Modify System Image](https://attack.mitre.org/techniques/T1601) may include implanted code to the operating system for network devices to provide access for adversaries using a specific password.  The modification includes a specific password which is implanted in the operating system image via the patch.  Upon authentication attempts, the inserted code will first check to see if the user input is the password. If so, access is granted. Otherwise, the implanted code will pass the credentials on for verification of potentially valid credentials.(Citation: Mandiant - Synful Knock)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Consider verifying the checksum of the operating system file and verifying the image of the operating system in memory.(Citation: Cisco IOS Software Integrity Assurance - Image File Verification)(Citation: Cisco IOS Software Integrity Assurance - Run-Time Memory Verification)
>> 
>> Detection of this behavior may be difficult, detection efforts may be focused on closely related adversary behaviors, such as [Modify System Image](https://attack.mitre.org/techniques/T1601).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.008 - Modify Authentication Process: Network Provider DLL</strong></summary>
>
><br>
>
>>[T1556.008 MITRE Page](https://attack.mitre.org/techniques/T1556/008)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may register malicious network provider dynamic link libraries (DLLs) to capture cleartext user credentials during the authentication process. Network provider DLLs allow Windows to interface with specific network protocols and can also support add-on credential management functions.(Citation: Network Provider API) During the logon process, Winlogon (the interactive logon module) sends credentials to the local `mpnotify.exe` process via RPC. The `mpnotify.exe` process then shares the credentials in cleartext with registered credential managers when notifying that a logon event is happening.(Citation: NPPSPY - Huntress)(Citation: NPPSPY Video)(Citation: NPLogonNotify) 
>> 
>> Adversaries can configure a malicious network provider DLL to receive credentials from `mpnotify.exe`.(Citation: NPPSPY) Once installed as a credential manager (via the Registry), a malicious DLL can receive and save credentials each time a user logs onto a Windows workstation or domain via the `NPLogonNotify()` function.(Citation: NPLogonNotify)
>> 
>> Adversaries may target planting malicious network provider DLLs on systems known to have increased logon activity and/or administrator logon activity, such as servers and domain controllers.(Citation: NPPSPY - Huntress)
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
>>-  Process: OS API Execution
>>-  Windows Registry: Windows Registry Key Creation
>>-  Windows Registry: Windows Registry Key Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.002 - Modify Authentication Process: Password Filter DLL</strong></summary>
>
><br>
>
>>[T1556.002 MITRE Page](https://attack.mitre.org/techniques/T1556/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may register malicious password filter dynamic link libraries (DLLs) into the authentication process to acquire user credentials as they are validated. 
>> 
>> Windows password filters are password policy enforcement mechanisms for both domain and local accounts. Filters are implemented as DLLs containing a method to validate potential passwords against password policies. Filter DLLs can be positioned on local computers for local accounts and/or domain controllers for domain accounts. Before registering new passwords in the Security Accounts Manager (SAM), the Local Security Authority (LSA) requests validation from each registered filter. Any potential changes cannot take effect until every registered filter acknowledges validation. 
>> 
>> Adversaries can register malicious password filters to harvest credentials from local computers and/or entire domains. To perform proper validation, filters must receive plain-text credentials from the LSA. A malicious password filter would receive these plain-text credentials every time a password request is made.(Citation: Carnal Ownage Password Filters Sept 2013)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for new, unfamiliar DLL files written to a domain controller and/or local computer. Monitor for changes to Registry entries for password filters (ex: <code>HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages</code>) and correlate then investigate the DLL files these files reference.
>> 
>> Password filters will also show up as an autorun and loaded DLL in lsass.exe.(Citation: Clymb3r Function Hook Passwords Sept 2013)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Creation
>>-  Module: Module Load
>>-  Windows Registry: Windows Registry Key Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.003 - Modify Authentication Process: Pluggable Authentication Modules</strong></summary>
>
><br>
>
>>[T1556.003 MITRE Page](https://attack.mitre.org/techniques/T1556/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may modify pluggable authentication modules (PAM) to access user credentials or enable otherwise unwarranted access to accounts. PAM is a modular system of configuration files, libraries, and executable files which guide authentication for many services. The most common authentication module is <code>pam_unix.so</code>, which retrieves, sets, and verifies account authentication information in <code>/etc/passwd</code> and <code>/etc/shadow</code>.(Citation: Apple PAM)(Citation: Man Pam_Unix)(Citation: Red Hat PAM)
>> 
>> Adversaries may modify components of the PAM system to create backdoors. PAM components, such as <code>pam_unix.so</code>, can be patched to accept arbitrary adversary supplied values as legitimate credentials.(Citation: PAM Backdoor)
>> 
>> Malicious modifications to the PAM system may also be abused to steal credentials. Adversaries may infect PAM resources with code to harvest user credentials, since the values exchanged with PAM components may be plain-text since PAM does not store passwords.(Citation: PAM Creds)(Citation: Apple PAM)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor PAM configuration and module paths (ex: <code>/etc/pam.d/</code>) for changes. Use system-integrity tools such as AIDE and monitoring tools such as auditd to monitor PAM files.
>> 
>> Look for suspicious account behavior across systems that share accounts, either user, admin, or service accounts. Examples: one account logged into multiple systems simultaneously; multiple accounts logged into the same machine simultaneously; accounts logged in at odd times (ex: when the user is not present) or outside of business hours. Activity may be from interactive login sessions or process ownership from accounts being used to execute binaries on a remote system as a particular account. Correlate other security systems with login information (e.g., a user has an active login session but has not entered the building or does not have VPN access).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Modification
>>-  Logon Session: Logon Session Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1556.005 - Modify Authentication Process: Reversible Encryption</strong></summary>
>
><br>
>
>>[T1556.005 MITRE Page](https://attack.mitre.org/techniques/T1556/005)
>>
>><details><summary>Description</summary>
>>
>> An adversary may abuse Active Directory authentication encryption properties to gain access to credentials on Windows systems. The <code>AllowReversiblePasswordEncryption</code> property specifies whether reversible password encryption for an account is enabled or disabled. By default this property is disabled (instead storing user credentials as the output of one-way hashing functions) and should not be enabled unless legacy or other software require it.(Citation: store_pwd_rev_enc)
>> 
>> If the property is enabled and/or a user changes their password after it is enabled, an adversary may be able to obtain the plaintext of passwords created/changed after the property was enabled. To decrypt the passwords, an adversary needs four components:
>> 
>> 1. Encrypted password (<code>G$RADIUSCHAP</code>) from the Active Directory user-structure <code>userParameters</code>
>> 2. 16 byte randomly-generated value (<code>G$RADIUSCHAPKEY</code>) also from <code>userParameters</code>
>> 3. Global LSA secret (<code>G$MSRADIUSCHAPKEY</code>)
>> 4. Static key hardcoded in the Remote Access Subauthentication DLL (<code>RASSFM.DLL</code>)
>> 
>> With this information, an adversary may be able to reproduce the encryption key and subsequently decrypt the encrypted password value.(Citation: how_pwd_rev_enc_1)(Citation: how_pwd_rev_enc_2)
>> 
>> An adversary may set this property at various scopes through Local Group Policy Editor, user properties, Fine-Grained Password Policy (FGPP), or via the ActiveDirectory [PowerShell](https://attack.mitre.org/techniques/T1059/001) module. For example, an adversary may implement and apply a FGPP to users or groups if the Domain Functional Level is set to "Windows Server 2008" or higher.(Citation: dump_pwd_dcsync) In PowerShell, an adversary may make associated changes to user settings using commands similar to <code>Set-ADUser -AllowReversiblePasswordEncryption $true</code>.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor property changes in Group Policy: <code>Computer Configuration\Windows Settings\Security Settings\Account Policies\Password Policy\Store passwords using reversible encryption</code>. By default, the property should be set to Disabled.
>> 
>> Monitor command-line usage for <code>-AllowReversiblePasswordEncryption $true</code> or other actions that could be related to malicious tampering of user settings (i.e. [Group Policy Modification](https://attack.mitre.org/techniques/T1484/001)). Furthermore, consider monitoring and/or blocking suspicious execution of Active Directory PowerShell modules, such as <code>Set-ADUser</code> and <code>Set-ADAccountControl</code>, that change account configurations. 
>> 
>> Monitor Fine-Grained Password Policies and regularly audit user accounts and group settings.(Citation: dump_pwd_dcsync)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Object Modification
>>-  Command: Command Execution
>>-  Script: Script Execution
>>-  User Account: User Account Metadata
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1111 - Multi-Factor Authentication Interception</summary>

>[T1111 MITRE Page](https://attack.mitre.org/techniques/T1111)
>
><details><summary>Description</summary>
>
> Adversaries may target multi-factor authentication (MFA) mechanisms, (i.e., smart cards, token generators, etc.) to gain access to credentials that can be used to access systems, services, and network resources. Use of MFA is recommended and provides a higher level of security than usernames and passwords alone, but organizations should be aware of techniques that could be used to intercept and bypass these security mechanisms. 
> 
> If a smart card is used for multi-factor authentication, then a keylogger will need to be used to obtain the password associated with a smart card during normal use. With both an inserted card and access to the smart card password, an adversary can connect to a network resource using the infected system to proxy the authentication with the inserted hardware token. (Citation: Mandiant M Trends 2011)
> 
> Adversaries may also employ a keylogger to similarly target other hardware tokens, such as RSA SecurID. Capturing token input (including a user's personal identification code) may provide temporary access (i.e. replay the one-time passcode until the next value rollover) as well as possibly enabling adversaries to reliably predict future authentication values (given access to both the algorithm and any seed values used to generate appended temporary codes). (Citation: GCN RSA June 2011)
> 
> Other methods of MFA may be intercepted and used by an adversary to authenticate. It is common for one-time codes to be sent via out-of-band communications (email, SMS). If the device and/or service is not secured, then it may be vulnerable to interception. Service providers can also be targeted: for example, an adversary may compromise an SMS messaging service in order to steal MFA codes sent to users’ phones.(Citation: Okta Scatter Swine 2022)
></details>
>
><details><summary>Detection</summary>
>
> Detecting use of proxied smart card connections by an adversary may be difficult because it requires the token to be inserted into a system; thus it is more likely to be in use by a legitimate user and blend in with other network behavior.
> 
> Similar to [Input Capture](https://attack.mitre.org/techniques/T1056), keylogging activity can take various forms but can may be detected via installation of a driver, setting a hook, or usage of particular API calls associated with polling to intercept keystrokes.
></details>
>
><details><summary>Data Sources</summary>
>
>- Driver: Driver Load
>-  Process: OS API Execution
>-  Windows Registry: Windows Registry Key Modification
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1621 - Multi-Factor Authentication Request Generation</summary>

>[T1621 MITRE Page](https://attack.mitre.org/techniques/T1621)
>
><details><summary>Description</summary>
>
> Adversaries may attempt to bypass multi-factor authentication (MFA) mechanisms and gain access to accounts by generating MFA requests sent to users.
> 
> Adversaries in possession of credentials to [Valid Accounts](https://attack.mitre.org/techniques/T1078) may be unable to complete the login process if they lack access to the 2FA or MFA mechanisms required as an additional credential and security control. To circumvent this, adversaries may abuse the automatic generation of push notifications to MFA services such as Duo Push, Microsoft Authenticator, Okta, or similar services to have the user grant access to their account. If adversaries lack credentials to victim accounts, they may also abuse automatic push notification generation when this option is configured for self-service password reset (SSPR).(Citation: Obsidian SSPR Abuse 2023)
> 
> In some cases, adversaries may continuously repeat login attempts in order to bombard users with MFA push notifications, SMS messages, and phone calls, potentially resulting in the user finally accepting the authentication request in response to “MFA fatigue.”(Citation: Russian 2FA Push Annoyance - Cimpanu)(Citation: MFA Fatigue Attacks - PortSwigger)(Citation: Suspected Russian Activity Targeting Government and Business Entities Around the Globe)
></details>
>
><details><summary>Detection</summary>
>
> Monitor user account logs as well as 2FA/MFA application logs for suspicious events: unusual login attempt source location, mismatch in location of login attempt and smart device receiving 2FA/MFA request prompts, and high volume of repeated login attempts, all of which may indicate user's primary credentials have been compromised minus 2FA/MFA mechanism. 
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Logon Session: Logon Session Creation
>-  Logon Session: Logon Session Metadata
>-  User Account: User Account Authentication
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1040 - Network Sniffing</summary>

>[T1040 MITRE Page](https://attack.mitre.org/techniques/T1040)
>
><details><summary>Description</summary>
>
> Adversaries may passively sniff network traffic to capture information about an environment, including authentication material passed over the network. Network sniffing refers to using the network interface on a system to monitor or capture information sent over a wired or wireless connection. An adversary may place a network interface into promiscuous mode to passively access data in transit over the network, or use span ports to capture a larger amount of data.
> 
> Data captured via this technique may include user credentials, especially those sent over an insecure, unencrypted protocol. Techniques for name service resolution poisoning, such as [LLMNR/NBT-NS Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001), can also be used to capture credentials to websites, proxies, and internal systems by redirecting traffic to an adversary.
> 
> Network sniffing may reveal configuration details, such as running services, version numbers, and other network characteristics (e.g. IP addresses, hostnames, VLAN IDs) necessary for subsequent [Lateral Movement](https://attack.mitre.org/tactics/TA0008) and/or [Defense Evasion](https://attack.mitre.org/tactics/TA0005) activities. Adversaries may likely also utilize network sniffing during [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557) (AiTM) to passively gain additional knowledge about the environment.
> 
> In cloud-based environments, adversaries may still be able to use traffic mirroring services to sniff network traffic from virtual machines. For example, AWS Traffic Mirroring, GCP Packet Mirroring, and Azure vTap allow users to define specified instances to collect traffic from and specified targets to send collected traffic to.(Citation: AWS Traffic Mirroring)(Citation: GCP Packet Mirroring)(Citation: Azure Virtual Network TAP) Often, much of this traffic will be in cleartext due to the use of TLS termination at the load balancer level to reduce the strain of encrypting and decrypting traffic.(Citation: Rhino Security Labs AWS VPC Traffic Mirroring)(Citation: SpecterOps AWS Traffic Mirroring) The adversary can then use exfiltration techniques such as Transfer Data to Cloud Account in order to access the sniffed traffic.(Citation: Rhino Security Labs AWS VPC Traffic Mirroring)
> 
> On network devices, adversaries may perform network captures using [Network Device CLI](https://attack.mitre.org/techniques/T1059/008) commands such as `monitor capture`.(Citation: US-CERT-TA18-106A)(Citation: capture_embedded_packet_on_software)
></details>
>
><details><summary>Detection</summary>
>
> Detecting the events leading up to sniffing network traffic may be the best method of detection. From the host level, an adversary would likely need to perform a [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557) attack against other devices on a wired network in order to capture traffic that was not to or from the current compromised system. This change in the flow of information is detectable at the enclave network level. Monitor for ARP spoofing and gratuitous ARP broadcasts. Detecting compromised network devices is a bit more challenging. Auditing administrator logins, configuration changes, and device images is required to detect malicious changes.
> 
> In cloud-based environments, monitor for the creation of new traffic mirrors or modification of existing traffic mirrors. For network infrastructure devices, collect AAA logging to monitor for the capture of network traffic.
></details>
>
><details><summary>Data Sources</summary>
>
>- Command: Command Execution
>-  Process: Process Creation
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1003 - OS Credential Dumping</summary>

>[T1003 MITRE Page](https://attack.mitre.org/techniques/T1003)
>
><details><summary>Description</summary>
>
> Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. Credentials can be obtained from OS caches, memory, or structures.(Citation: Brining MimiKatz to Unix) Credentials can then be used to perform [Lateral Movement](https://attack.mitre.org/tactics/TA0008) and access restricted information.
> 
> Several of the tools mentioned in associated sub-techniques may be used by both adversaries and professional security testers. Additional custom tools likely exist as well.
></details>
>
><details><summary>Detection</summary>
>
> ### Windows
> Monitor for unexpected processes interacting with lsass.exe.(Citation: Medium Detecting Attempts to Steal Passwords from Memory) Common credential dumpers such as [Mimikatz](https://attack.mitre.org/software/S0002) access the LSA Subsystem Service (LSASS) process by opening the process, locating the LSA secrets key, and decrypting the sections in memory where credential details are stored. Credential dumpers may also use methods for reflective [Process Injection](https://attack.mitre.org/techniques/T1055) to reduce potential indicators of malicious activity.
> 
> Hash dumpers open the Security Accounts Manager (SAM) on the local file system (%SystemRoot%/system32/config/SAM) or create a dump of the Registry SAM key to access stored account password hashes. Some hash dumpers will open the local file system as a device and parse to the SAM table to avoid file access defenses. Others will make an in-memory copy of the SAM table before reading hashes. Detection of compromised [Valid Accounts](https://attack.mitre.org/techniques/T1078) in-use by adversaries may help as well. 
> 
> On Windows 8.1 and Windows Server 2012 R2, monitor Windows Logs for LSASS.exe creation to verify that LSASS started as a protected process.
> 
> Monitor processes and command-line arguments for program execution that may be indicative of credential dumping. Remote access tools may contain built-in features or incorporate existing tools like [Mimikatz](https://attack.mitre.org/software/S0002). [PowerShell](https://attack.mitre.org/techniques/T1059/001) scripts also exist that contain credential dumping functionality, such as PowerSploit's Invoke-Mimikatz module, (Citation: Powersploit) which may require additional logging features to be configured in the operating system to collect necessary information for analysis.
> 
> Monitor domain controller logs for replication requests and other unscheduled activity possibly associated with DCSync. (Citation: Microsoft DRSR Dec 2017) (Citation: Microsoft GetNCCChanges) (Citation: Samba DRSUAPI) Note: Domain controllers may not log replication requests originating from the default domain controller account. (Citation: Harmj0y DCSync Sept 2015). Also monitor for network protocols  (Citation: Microsoft DRSR Dec 2017) (Citation: Microsoft NRPC Dec 2017) and other replication requests (Citation: Microsoft SAMR) from IPs not associated with known domain controllers. (Citation: AdSecurity DCSync Sept 2015)
> 
> ### Linux
> To obtain the passwords and hashes stored in memory, processes must open a maps file in the `/proc` filesystem for the process being analyzed. This file is stored under the path `/proc/<pid>/maps`, where the `<pid>` directory is the unique pid of the program being interrogated for such authentication data. The AuditD monitoring tool, which ships stock in many Linux distributions, can be used to watch for hostile processes opening this file in the proc file system, alerting on the pid, process name, and arguments of such programs.
></details>
>
><details><summary>Data Sources</summary>
>
>- Active Directory: Active Directory Object Access
>-  Command: Command Execution
>-  File: File Access
>-  File: File Creation
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
>-  Process: OS API Execution
>-  Process: Process Access
>-  Process: Process Creation
>-  Windows Registry: Windows Registry Key Access
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1003.008 - OS Credential Dumping: /etc/passwd and /etc/shadow</strong></summary>
>
><br>
>
>>[T1003.008 MITRE Page](https://attack.mitre.org/techniques/T1003/008)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to dump the contents of <code>/etc/passwd</code> and <code>/etc/shadow</code> to enable offline password cracking. Most modern Linux operating systems use a combination of <code>/etc/passwd</code> and <code>/etc/shadow</code> to store user account information, including password hashes in <code>/etc/shadow</code>. By default, <code>/etc/shadow</code> is only readable by the root user.(Citation: Linux Password and Shadow File Formats)
>> 
>> Linux stores user information such as user ID, group ID, home directory path, and login shell in <code>/etc/passwd</code>. A "user" on the system may belong to a person or a service. All password hashes are stored in <code>/etc/shadow</code> - including entries for users with no passwords and users with locked or disabled accounts.(Citation: Linux Password and Shadow File Formats)
>> 
>> Adversaries may attempt to read or dump the <code>/etc/passwd</code> and <code>/etc/shadow</code> files on Linux systems via command line utilities such as the <code>cat</code> command.(Citation: Arctic Wolf) Additionally, the Linux utility <code>unshadow</code> can be used to combine the two files in a format suited for password cracking utilities such as John the Ripper - for example, via the command <code>/usr/bin/unshadow /etc/passwd /etc/shadow > /tmp/crack.password.db</code>(Citation: nixCraft - John the Ripper). Since the user information stored in <code>/etc/passwd</code> are linked to the password hashes in <code>/etc/shadow</code>, an adversary would need to have access to both.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> The AuditD monitoring tool, which ships stock in many Linux distributions, can be used to watch for hostile processes attempting to access <code>/etc/passwd</code> and <code>/etc/shadow</code>, alerting on the pid, process name, and arguments of such programs.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.005 - OS Credential Dumping: Cached Domain Credentials</strong></summary>
>
><br>
>
>>[T1003.005 MITRE Page](https://attack.mitre.org/techniques/T1003/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to access cached domain credentials used to allow authentication to occur in the event a domain controller is unavailable.(Citation: Microsoft - Cached Creds)
>> 
>> On Windows Vista and newer, the hash format is DCC2 (Domain Cached Credentials version 2) hash, also known as MS-Cache v2 hash.(Citation: PassLib mscache) The number of default cached credentials varies and can be altered per system. This hash does not allow pass-the-hash style attacks, and instead requires [Password Cracking](https://attack.mitre.org/techniques/T1110/002) to recover the plaintext password.(Citation: ired mscache)
>> 
>> On Linux systems, Active Directory credentials can be accessed through caches maintained by software like System Security Services Daemon (SSSD) or Quest Authentication Services (formerly VAS). Cached credential hashes are typically located at `/var/lib/sss/db/cache.[domain].ldb` for SSSD or `/var/opt/quest/vas/authcache/vas_auth.vdb` for Quest. Adversaries can use utilities, such as `tdbdump`, on these database files to dump the cached hashes and use [Password Cracking](https://attack.mitre.org/techniques/T1110/002) to obtain the plaintext password.(Citation: Brining MimiKatz to Unix) 
>> 
>> With SYSTEM or sudo access, the tools/utilities such as [Mimikatz](https://attack.mitre.org/software/S0002), [Reg](https://attack.mitre.org/software/S0075), and secretsdump.py for Windows or Linikatz for Linux can be used to extract the cached credentials.(Citation: Brining MimiKatz to Unix)
>> 
>> Note: Cached credentials for Windows Vista are derived using PBKDF2.(Citation: PassLib mscache)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor processes and command-line arguments for program execution that may be indicative of credential dumping. Remote access tools may contain built-in features or incorporate existing tools like Mimikatz. PowerShell scripts also exist that contain credential dumping functionality, such as PowerSploit's Invoke-Mimikatz module,(Citation: Powersploit) which may require additional logging features to be configured in the operating system to collect necessary information for analysis.
>> 
>> Detection of compromised [Valid Accounts](https://attack.mitre.org/techniques/T1078) in-use by adversaries may help as well.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.006 - OS Credential Dumping: DCSync</strong></summary>
>
><br>
>
>>[T1003.006 MITRE Page](https://attack.mitre.org/techniques/T1003/006)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to access credentials and other sensitive information by abusing a Windows Domain Controller's application programming interface (API)(Citation: Microsoft DRSR Dec 2017) (Citation: Microsoft GetNCCChanges) (Citation: Samba DRSUAPI) (Citation: Wine API samlib.dll) to simulate the replication process from a remote domain controller using a technique called DCSync.
>> 
>> Members of the Administrators, Domain Admins, and Enterprise Admin groups or computer accounts on the domain controller are able to run DCSync to pull password data(Citation: ADSecurity Mimikatz DCSync) from Active Directory, which may include current and historical hashes of potentially useful accounts such as KRBTGT and Administrators. The hashes can then in turn be used to create a [Golden Ticket](https://attack.mitre.org/techniques/T1558/001) for use in [Pass the Ticket](https://attack.mitre.org/techniques/T1550/003)(Citation: Harmj0y Mimikatz and DCSync) or change an account's password as noted in [Account Manipulation](https://attack.mitre.org/techniques/T1098).(Citation: InsiderThreat ChangeNTLM July 2017)
>> 
>> DCSync functionality has been included in the "lsadump" module in [Mimikatz](https://attack.mitre.org/software/S0002).(Citation: GitHub Mimikatz lsadump Module) Lsadump also includes NetSync, which performs DCSync over a legacy replication protocol.(Citation: Microsoft NRPC Dec 2017)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor domain controller logs for replication requests and other unscheduled activity possibly associated with DCSync.(Citation: Microsoft DRSR Dec 2017) (Citation: Microsoft GetNCCChanges) (Citation: Samba DRSUAPI) Also monitor for network protocols(Citation: Microsoft DRSR Dec 2017) (Citation: Microsoft NRPC Dec 2017) and other replication requests(Citation: Microsoft SAMR) from IPs not associated with known domain controllers.(Citation: AdSecurity DCSync Sept 2015)
>> 
>> Note: Domain controllers may not log replication requests originating from the default domain controller account.(Citation: Harmj0y DCSync Sept 2015)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Object Access
>>-  Network Traffic: Network Traffic Content
>>-  Network Traffic: Network Traffic Flow
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.004 - OS Credential Dumping: LSA Secrets</strong></summary>
>
><br>
>
>>[T1003.004 MITRE Page](https://attack.mitre.org/techniques/T1003/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries with SYSTEM access to a host may attempt to access Local Security Authority (LSA) secrets, which can contain a variety of different credential materials, such as credentials for service accounts.(Citation: Passcape LSA Secrets)(Citation: Microsoft AD Admin Tier Model)(Citation: Tilbury Windows Credentials) LSA secrets are stored in the registry at <code>HKEY_LOCAL_MACHINE\SECURITY\Policy\Secrets</code>. LSA secrets can also be dumped from memory.(Citation: ired Dumping LSA Secrets)
>> 
>> [Reg](https://attack.mitre.org/software/S0075) can be used to extract from the Registry. [Mimikatz](https://attack.mitre.org/software/S0002) can be used to extract secrets from memory.(Citation: ired Dumping LSA Secrets)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor processes and command-line arguments for program execution that may be indicative of credential dumping. Remote access tools may contain built-in features or incorporate existing tools like Mimikatz. PowerShell scripts also exist that contain credential dumping functionality, such as PowerSploit's Invoke-Mimikatz module,(Citation: Powersploit) which may require additional logging features to be configured in the operating system to collect necessary information for analysis.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  Windows Registry: Windows Registry Key Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.001 - OS Credential Dumping: LSASS Memory</strong></summary>
>
><br>
>
>>[T1003.001 MITRE Page](https://attack.mitre.org/techniques/T1003/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). After a user logs on, the system generates and stores a variety of credential materials in LSASS process memory. These credential materials can be harvested by an administrative user or SYSTEM and used to conduct [Lateral Movement](https://attack.mitre.org/tactics/TA0008) using [Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550).
>> 
>> As well as in-memory techniques, the LSASS process memory can be dumped from the target host and analyzed on a local system.
>> 
>> For example, on the target host use procdump:
>> 
>> * <code>procdump -ma lsass.exe lsass_dump</code>
>> 
>> Locally, mimikatz can be run using:
>> 
>> * <code>sekurlsa::Minidump lsassdump.dmp</code>
>> * <code>sekurlsa::logonPasswords</code>
>> 
>> Built-in Windows tools such as `comsvcs.dll` can also be used:
>> 
>> * <code>rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump PID  lsass.dmp full</code>(Citation: Volexity Exchange Marauder March 2021)(Citation: Symantec Attacks Against Government Sector)
>> 
>> Similar to [Image File Execution Options Injection](https://attack.mitre.org/techniques/T1546/012), the silent process exit mechanism can be abused to create a memory dump of `lsass.exe` through Windows Error Reporting (`WerFault.exe`).(Citation: Deep Instinct LSASS)
>> 
>> Windows Security Support Provider (SSP) DLLs are loaded into LSASS process at system start. Once loaded into the LSA, SSP DLLs have access to encrypted and plaintext passwords that are stored in Windows, such as any logged-on user's Domain password or smart card PINs. The SSP configuration is stored in two Registry keys: <code>HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages</code> and <code>HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig\Security Packages</code>. An adversary may modify these Registry keys to add new SSPs, which will be loaded the next time the system boots, or when the AddSecurityPackage Windows API function is called.(Citation: Graeber 2014)
>> 
>> The following SSPs can be used to access credentials:
>> 
>> * Msv: Interactive logons, batch logons, and service logons are done through the MSV authentication package.
>> * Wdigest: The Digest Authentication protocol is designed for use with Hypertext Transfer Protocol (HTTP) and Simple Authentication Security Layer (SASL) exchanges.(Citation: TechNet Blogs Credential Protection)
>> * Kerberos: Preferred for mutual client-server domain authentication in Windows 2000 and later.
>> * CredSSP:  Provides SSO and Network Level Authentication for Remote Desktop Services.(Citation: TechNet Blogs Credential Protection)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for unexpected processes interacting with LSASS.exe.(Citation: Medium Detecting Attempts to Steal Passwords from Memory) Common credential dumpers such as Mimikatz access LSASS.exe by opening the process, locating the LSA secrets key, and decrypting the sections in memory where credential details are stored. Credential dumpers may also use methods for reflective [Process Injection](https://attack.mitre.org/techniques/T1055) to reduce potential indicators of malicious activity.
>> 
>> On Windows 8.1 and Windows Server 2012 R2, monitor Windows Logs for LSASS.exe creation to verify that LSASS started as a protected process.
>> 
>> Monitor processes and command-line arguments for program execution that may be indicative of credential dumping. Remote access tools may contain built-in features or incorporate existing tools like Mimikatz. PowerShell scripts also exist that contain credential dumping functionality, such as PowerSploit's Invoke-Mimikatz module,(Citation: Powersploit) which may require additional logging features to be configured in the operating system to collect necessary information for analysis.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Creation
>>-  Logon Session: Logon Session Creation
>>-  Process: OS API Execution
>>-  Process: Process Access
>>-  Process: Process Creation
>>-  Windows Registry: Windows Registry Key Modification
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.003 - OS Credential Dumping: NTDS</strong></summary>
>
><br>
>
>>[T1003.003 MITRE Page](https://attack.mitre.org/techniques/T1003/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to access or create a copy of the Active Directory domain database in order to steal credential information, as well as obtain other information about domain members such as devices, users, and access rights. By default, the NTDS file (NTDS.dit) is located in <code>%SystemRoot%\NTDS\Ntds.dit</code> of a domain controller.(Citation: Wikipedia Active Directory)
>> 
>> In addition to looking for NTDS files on active Domain Controllers, adversaries may search for backups that contain the same or similar information.(Citation: Metcalf 2015)
>> 
>> The following tools and techniques can be used to enumerate the NTDS file and the contents of the entire Active Directory hashes.
>> 
>> * Volume Shadow Copy
>> * secretsdump.py
>> * Using the in-built Windows tool, ntdsutil.exe
>> * Invoke-NinjaCopy
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor processes and command-line arguments for program execution that may be indicative of credential dumping, especially attempts to access or copy the NTDS.dit.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.007 - OS Credential Dumping: Proc Filesystem</strong></summary>
>
><br>
>
>>[T1003.007 MITRE Page](https://attack.mitre.org/techniques/T1003/007)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather credentials from the proc filesystem or `/proc`. The proc filesystem is a pseudo-filesystem used as an interface to kernel data structures for Linux based systems managing virtual memory. For each process, the `/proc/<PID>/maps` file shows how memory is mapped within the process’s virtual address space. And `/proc/<PID>/mem`, exposed for debugging purposes, provides access to the process’s virtual address space.(Citation: Picus Labs Proc cump 2022)(Citation: baeldung Linux proc map 2022)
>> 
>> When executing with root privileges, adversaries can search these memory locations for all processes on a system that contain patterns indicative of credentials. Adversaries may use regex patterns, such as <code>grep -E "^[0-9a-f-]* r" /proc/"$pid"/maps | cut -d' ' -f 1</code>, to look for fixed strings in memory structures or cached hashes.(Citation: atomic-red proc file system) When running without privileged access, processes can still view their own virtual memory locations. Some services or programs may save credentials in clear text inside the process’s memory.(Citation: MimiPenguin GitHub May 2017)(Citation: Polop Linux PrivEsc Gitbook)
>> 
>> If running as or with the permissions of a web browser, a process can search the `/maps` & `/mem` locations for common website credential patterns (that can also be used to find adjacent memory within the same structure) in which hashes or cleartext credentials may be located.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> To obtain the passwords and hashes stored in memory, processes must open a maps file in the `/proc` filesystem for the process being analyzed. This file is stored under the path `/proc/PID/maps`, where the `PID` directory is the unique pid of the program being interrogated for such authentication data. The AuditD monitoring tool, which ships stock in many Linux distributions, can be used to watch for hostile processes opening this file in the proc file system, alerting on the pid, process name, and arguments of such programs.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1003.002 - OS Credential Dumping: Security Account Manager</strong></summary>
>
><br>
>
>>[T1003.002 MITRE Page](https://attack.mitre.org/techniques/T1003/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database either through in-memory techniques or through the Windows Registry where the SAM database is stored. The SAM is a database file that contains local accounts for the host, typically those found with the <code>net user</code> command. Enumerating the SAM database requires SYSTEM level access.
>> 
>> A number of tools can be used to retrieve the SAM file through in-memory techniques:
>> 
>> * pwdumpx.exe
>> * [gsecdump](https://attack.mitre.org/software/S0008)
>> * [Mimikatz](https://attack.mitre.org/software/S0002)
>> * secretsdump.py
>> 
>> Alternatively, the SAM can be extracted from the Registry with Reg:
>> 
>> * <code>reg save HKLM\sam sam</code>
>> * <code>reg save HKLM\system system</code>
>> 
>> Creddump7 can then be used to process the SAM database locally to retrieve hashes.(Citation: GitHub Creddump7)
>> 
>> Notes: 
>> 
>> * RID 500 account is the local, built-in administrator.
>> * RID 501 is the guest account.
>> * User accounts start with a RID of 1,000+.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Hash dumpers open the Security Accounts Manager (SAM) on the local file system (<code>%SystemRoot%/system32/config/SAM</code>) or create a dump of the Registry SAM key to access stored account password hashes. Some hash dumpers will open the local file system as a device and parse to the SAM table to avoid file access defenses. Others will make an in-memory copy of the SAM table before reading hashes. Detection of compromised [Valid Accounts](https://attack.mitre.org/techniques/T1078) in-use by adversaries may help as well.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  File: File Creation
>>-  Windows Registry: Windows Registry Key Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1528 - Steal Application Access Token</summary>

>[T1528 MITRE Page](https://attack.mitre.org/techniques/T1528)
>
><details><summary>Description</summary>
>
> Adversaries can steal application access tokens as a means of acquiring credentials to access remote systems and resources.
> 
> Application access tokens are used to make authorized API requests on behalf of a user or service and are commonly used as a way to access resources in cloud and container-based applications and software-as-a-service (SaaS).(Citation: Auth0 - Why You Should Always Use Access Tokens to Secure APIs Sept 2019)  Adversaries who steal account API tokens in cloud and containerized environments may be able to access data and perform actions with the permissions of these accounts, which can lead to privilege escalation and further compromise of the environment.
> 
> For example, in Kubernetes environments, processes running inside a container may communicate with the Kubernetes API server using service account tokens. If a container is compromised, an adversary may be able to steal the container’s token and thereby gain access to Kubernetes API commands.(Citation: Kubernetes Service Accounts)  
> 
> Similarly, instances within continuous-development / continuous-integration (CI/CD) pipelines will often use API tokens to authenticate to other services for testing and deployment.(Citation: Cider Security Top 10 CICD Security Risks) If these pipelines are compromised, adversaries may be able to steal these tokens and leverage their privileges. 
> 
> In Azure, an adversary who compromises a resource with an attached Managed Identity, such as an Azure VM, can request short-lived tokens through the Azure Instance Metadata Service (IMDS). These tokens can then facilitate unauthorized actions or further access to other Azure services, bypassing typical credential-based authentication.(Citation: Entra Managed Identities 2025)(Citation: SpecterOps Managed Identity 2022)
> 
> Token theft can also occur through social engineering, in which case user action may be required to grant access. OAuth is one commonly implemented framework that issues tokens to users for access to systems. An application desiring access to cloud-based services or protected APIs can gain entry using OAuth 2.0 through a variety of authorization protocols. An example commonly-used sequence is Microsoft's Authorization Code Grant flow.(Citation: Microsoft Identity Platform Protocols May 2019)(Citation: Microsoft - OAuth Code Authorization flow - June 2019) An OAuth access token enables a third-party application to interact with resources containing user data in the ways requested by the application without obtaining user credentials. 
>  
> Adversaries can leverage OAuth authorization by constructing a malicious application designed to be granted access to resources with the target user's OAuth token.(Citation: Amnesty OAuth Phishing Attacks, August 2019)(Citation: Trend Micro Pawn Storm OAuth 2017) The adversary will need to complete registration of their application with the authorization server, for example Microsoft Identity Platform using Azure Portal, the Visual Studio IDE, the command-line interface, PowerShell, or REST API calls.(Citation: Microsoft - Azure AD App Registration - May 2019) Then, they can send a [Spearphishing Link](https://attack.mitre.org/techniques/T1566/002) to the target user to entice them to grant access to the application. Once the OAuth access token is granted, the application can gain potentially long-term access to features of the user account through [Application Access Token](https://attack.mitre.org/techniques/T1550/001).(Citation: Microsoft - Azure AD Identity Tokens - Aug 2019)
> 
> Application access tokens may function within a limited lifetime, limiting how long an adversary can utilize the stolen token. However, in some cases, adversaries can also steal application refresh tokens(Citation: Auth0 Understanding Refresh Tokens), allowing them to obtain new access tokens without prompting the user.  
></details>
>
><details><summary>Detection</summary>
>
> Administrators should set up monitoring to trigger automatic alerts when policy criteria are met. For example, using a Cloud Access Security Broker (CASB), admins can create a “High severity app permissions” policy that generates alerts if apps request high severity permissions or send permissions requests for too many users.
> 
> Security analysts can hunt for malicious apps using the tools available in their CASB, identity provider, or resource provider (depending on platform.) For example, they can filter for apps that are authorized by a small number of users, apps requesting high risk permissions, permissions incongruous with the app’s purpose, or apps with old “Last authorized” fields. A specific app can be investigated using an activity log displaying activities the app has performed, although some activities may be mis-logged as being performed by the user. App stores can be useful resources to further investigate suspicious apps.
> 
> Administrators can set up a variety of logs and leverage audit tools to monitor actions that can be conducted as a result of OAuth 2.0 access. For instance, audit reports enable admins to identify privilege escalation actions such as role creations or policy modifications, which could be actions performed after initial access.
></details>
>
><details><summary>Data Sources</summary>
>
>- Active Directory: Active Directory Object Modification
>-  User Account: User Account Modification
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1539 - Steal Web Session Cookie</summary>

>[T1539 MITRE Page](https://attack.mitre.org/techniques/T1539)
>
><details><summary>Description</summary>
>
> An adversary may steal web application or service session cookies and use them to gain access to web applications or Internet services as an authenticated user without needing credentials. Web applications and services often use session cookies as an authentication token after a user has authenticated to a website.
> 
> Cookies are often valid for an extended period of time, even if the web application is not actively used. Cookies can be found on disk, in the process memory of the browser, and in network traffic to remote systems. Additionally, other applications on the targets machine might store sensitive authentication cookies in memory (e.g. apps which authenticate to cloud services). Session cookies can be used to bypasses some multi-factor authentication protocols.(Citation: Pass The Cookie)
> 
> There are several examples of malware targeting cookies from web browsers on the local system.(Citation: Kaspersky TajMahal April 2019)(Citation: Unit 42 Mac Crypto Cookies January 2019) Adversaries may also steal cookies by injecting malicious JavaScript content into websites or relying on [User Execution](https://attack.mitre.org/techniques/T1204) by tricking victims into running malicious JavaScript in their browser.(Citation: Talos Roblox Scam 2023)(Citation: Krebs Discord Bookmarks 2023)
> 
> There are also open source frameworks such as `Evilginx2` and `Muraena` that can gather session cookies through a malicious proxy (e.g., [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557)) that can be set up by an adversary and used in phishing campaigns.(Citation: Github evilginx2)(Citation: GitHub Mauraena)
> 
> After an adversary acquires a valid cookie, they can then perform a [Web Session Cookie](https://attack.mitre.org/techniques/T1550/004) technique to login to the corresponding web application.
></details>
>
><details><summary>Detection</summary>
>
> Monitor for attempts to access files and repositories on a local system that are used to store browser session cookies. Monitor for attempts by programs to inject into or dump browser process memory.
></details>
>
><details><summary>Data Sources</summary>
>
>- File: File Access
>-  Process: Process Access
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1649 - Steal or Forge Authentication Certificates</summary>

>[T1649 MITRE Page](https://attack.mitre.org/techniques/T1649)
>
><details><summary>Description</summary>
>
> Adversaries may steal or forge certificates used for authentication to access remote systems or resources. Digital certificates are often used to sign and encrypt messages and/or files. Certificates are also used as authentication material. For example, Entra ID device certificates and Active Directory Certificate Services (AD CS) certificates bind to an identity and can be used as credentials for domain accounts.(Citation: O365 Blog Azure AD Device IDs)(Citation: Microsoft AD CS Overview)
> 
> Authentication certificates can be both stolen and forged. For example, AD CS certificates can be stolen from encrypted storage (in the Registry or files)(Citation: APT29 Deep Look at Credential Roaming), misplaced certificate files (i.e. [Unsecured Credentials](https://attack.mitre.org/techniques/T1552)), or directly from the Windows certificate store via various crypto APIs.(Citation: SpecterOps Certified Pre Owned)(Citation: GitHub CertStealer)(Citation: GitHub GhostPack Certificates) With appropriate enrollment rights, users and/or machines within a domain can also request and/or manually renew certificates from enterprise certificate authorities (CA). This enrollment process defines various settings and permissions associated with the certificate. Of note, the certificate’s extended key usage (EKU) values define signing, encryption, and authentication use cases, while the certificate’s subject alternative name (SAN) values define the certificate owner’s alternate names.(Citation: Medium Certified Pre Owned)
> 
> Abusing certificates for authentication credentials may enable other behaviors such as [Lateral Movement](https://attack.mitre.org/tactics/TA0008). Certificate-related misconfigurations may also enable opportunities for [Privilege Escalation](https://attack.mitre.org/tactics/TA0004), by way of allowing users to impersonate or assume privileged accounts or permissions via the identities (SANs) associated with a certificate. These abuses may also enable [Persistence](https://attack.mitre.org/tactics/TA0003) via stealing or forging certificates that can be used as [Valid Accounts](https://attack.mitre.org/techniques/T1078) for the duration of the certificate's validity, despite user password resets. Authentication certificates can also be stolen and forged for machine accounts.
> 
> Adversaries who have access to root (or subordinate) CA certificate private keys (or mechanisms protecting/managing these keys) may also establish [Persistence](https://attack.mitre.org/tactics/TA0003) by forging arbitrary authentication certificates for the victim domain (known as “golden” certificates).(Citation: Medium Certified Pre Owned) Adversaries may also target certificates and related services in order to access other forms of credentials, such as [Golden Ticket](https://attack.mitre.org/techniques/T1558/001) ticket-granting tickets (TGT) or NTLM plaintext.(Citation: Medium Certified Pre Owned)
></details>
>
><details><summary>Detection</summary>
>
> None
></details>
>
><details><summary>Data Sources</summary>
>
>- Active Directory: Active Directory Credential Request
>-  Active Directory: Active Directory Object Modification
>-  Application Log: Application Log Content
>-  Command: Command Execution
>-  File: File Access
>-  Logon Session: Logon Session Creation
>-  Windows Registry: Windows Registry Key Access
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

---

</details>

<details><summary>T1558 - Steal or Forge Kerberos Tickets</summary>

>[T1558 MITRE Page](https://attack.mitre.org/techniques/T1558)
>
><details><summary>Description</summary>
>
> Adversaries may attempt to subvert Kerberos authentication by stealing or forging Kerberos tickets to enable [Pass the Ticket](https://attack.mitre.org/techniques/T1550/003). Kerberos is an authentication protocol widely used in modern Windows domain environments. In Kerberos environments, referred to as “realms”, there are three basic participants: client, service, and Key Distribution Center (KDC).(Citation: ADSecurity Kerberos Ring Decoder) Clients request access to a service and through the exchange of Kerberos tickets, originating from KDC, they are granted access after having successfully authenticated. The KDC is responsible for both authentication and ticket granting.  Adversaries may attempt to abuse Kerberos by stealing tickets or forging tickets to enable unauthorized access.
> 
> On Windows, the built-in <code>klist</code> utility can be used to list and analyze cached Kerberos tickets.(Citation: Microsoft Klist)
></details>
>
><details><summary>Detection</summary>
>
> Monitor for anomalous Kerberos activity, such as malformed or blank fields in Windows logon/logoff events (Event ID 4624, 4672, 4634), RC4 encryption within ticket granting tickets (TGTs), and ticket granting service (TGS) requests without preceding TGT requests.(Citation: ADSecurity Detecting Forged Tickets)(Citation: Stealthbits Detect PtT 2019)(Citation: CERT-EU Golden Ticket Protection)
> 
> Monitor the lifetime of TGT tickets for values that differ from the default domain duration.(Citation: Microsoft Kerberos Golden Ticket)
> 
> Monitor for indications of [Pass the Ticket](https://attack.mitre.org/techniques/T1550/003) being used to move laterally. 
> 
> Enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests. Particularly investigate irregular patterns of activity (ex: accounts making numerous requests, Event ID 4769, within a small time frame, especially if they also request RC4 encryption [Type 0x17]).(Citation: Microsoft Detecting Kerberoasting Feb 2018) (Citation: AdSecurity Cracking Kerberos Dec 2015)
> 
> Monitor for unexpected processes interacting with lsass.exe.(Citation: Medium Detecting Attempts to Steal Passwords from Memory) Common credential dumpers such as [Mimikatz](https://attack.mitre.org/software/S0002) access the LSA Subsystem Service (LSASS) process by opening the process, locating the LSA secrets key, and decrypting the sections in memory where credential details, including Kerberos tickets, are stored.
> 
> Monitor for unusual processes accessing <code>secrets.ldb</code> and <code>.secrets.mkey</code> located in <code>/var/lib/sss/secrets/</code>.
></details>
>
><details><summary>Data Sources</summary>
>
>- Active Directory: Active Directory Credential Request
>-  Command: Command Execution
>-  File: File Access
>-  Logon Session: Logon Session Metadata
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1558.004 - Steal or Forge Kerberos Tickets: AS-REP Roasting</strong></summary>
>
><br>
>
>>[T1558.004 MITRE Page](https://attack.mitre.org/techniques/T1558/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may reveal credentials of accounts that have disabled Kerberos preauthentication by [Password Cracking](https://attack.mitre.org/techniques/T1110/002) Kerberos messages.(Citation: Harmj0y Roasting AS-REPs Jan 2017) 
>> 
>> Preauthentication offers protection against offline [Password Cracking](https://attack.mitre.org/techniques/T1110/002). When enabled, a user requesting access to a resource initiates communication with the Domain Controller (DC) by sending an Authentication Server Request (AS-REQ) message with a timestamp that is encrypted with the hash of their password. If and only if the DC is able to successfully decrypt the timestamp with the hash of the user’s password, it will then send an Authentication Server Response (AS-REP) message that contains the Ticket Granting Ticket (TGT) to the user. Part of the AS-REP message is signed with the user’s password.(Citation: Microsoft Kerberos Preauth 2014)
>> 
>> For each account found without preauthentication, an adversary may send an AS-REQ message without the encrypted timestamp and receive an AS-REP message with TGT data which may be encrypted with an insecure algorithm such as RC4. The recovered encrypted data may be vulnerable to offline [Password Cracking](https://attack.mitre.org/techniques/T1110/002) attacks similarly to [Kerberoasting](https://attack.mitre.org/techniques/T1558/003) and expose plaintext credentials. (Citation: Harmj0y Roasting AS-REPs Jan 2017)(Citation: Stealthbits Cracking AS-REP Roasting Jun 2019) 
>> 
>> An account registered to a domain, with or without special privileges, can be abused to list all domain accounts that have preauthentication disabled by utilizing Windows tools like [PowerShell](https://attack.mitre.org/techniques/T1059/001) with an LDAP filter. Alternatively, the adversary may send an AS-REQ message for each user. If the DC responds without errors, the account does not require preauthentication and the AS-REP message will already contain the encrypted data. (Citation: Harmj0y Roasting AS-REPs Jan 2017)(Citation: Stealthbits Cracking AS-REP Roasting Jun 2019)
>> 
>> Cracked hashes may enable [Persistence](https://attack.mitre.org/tactics/TA0003), [Privilege Escalation](https://attack.mitre.org/tactics/TA0004), and [Lateral Movement](https://attack.mitre.org/tactics/TA0008) via access to [Valid Accounts](https://attack.mitre.org/techniques/T1078).(Citation: SANS Attacking Kerberos Nov 2014)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests. Particularly investigate irregular patterns of activity (ex: accounts making numerous requests, Event ID 4768 and 4769, within a small time frame, especially if they also request RC4 encryption [Type 0x17], pre-authentication not required [Type: 0x0]).(Citation: AdSecurity Cracking Kerberos Dec 2015)(Citation: Microsoft Detecting Kerberoasting Feb 2018)(Citation: Microsoft 4768 TGT 2017)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Credential Request
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1558.005 - Steal or Forge Kerberos Tickets: Ccache Files</strong></summary>
>
><br>
>
>>[T1558.005 MITRE Page](https://attack.mitre.org/techniques/T1558/005)
>>
>><details><summary>Description</summary>
>>
>> 
>> Adversaries may attempt to steal Kerberos tickets stored in credential cache files (or ccache). These files are used for short term storage of a user's active session credentials. The ccache file is created upon user authentication and allows for access to multiple services without the user having to re-enter credentials. 
>> 
>> The <code>/etc/krb5.conf</code> configuration file and the <code>KRB5CCNAME</code> environment variable are used to set the storage location for ccache entries. On Linux, credentials are typically stored in the `/tmp` directory with a naming format of `krb5cc_%UID%` or `krb5.ccache`. On macOS, ccache entries are stored by default in memory with an `API:{uuid}` naming scheme. Typically, users interact with ticket storage using <code>kinit</code>, which obtains a Ticket-Granting-Ticket (TGT) for the principal; <code>klist</code>, which lists obtained tickets currently held in the credentials cache; and other built-in binaries.(Citation: Kerberos GNU/Linux)(Citation: Binary Defense Kerberos Linux)
>> 
>> Adversaries can collect tickets from ccache files stored on disk and authenticate as the current user without their password to perform [Pass the Ticket](https://attack.mitre.org/techniques/T1550/003) attacks. Adversaries can also use these tickets to impersonate legitimate users with elevated privileges to perform [Privilege Escalation](https://attack.mitre.org/tactics/TA0004). Tools like Kekeo can also be used by adversaries to convert ccache files to Windows format for further [Lateral Movement](https://attack.mitre.org/tactics/TA0008). On macOS, adversaries may use open-source tools or the Kerberos framework to interact with ccache files and extract TGTs or Service Tickets via lower-level APIs.(Citation: SpectorOps Bifrost Kerberos macOS 2019)(Citation: Linux Kerberos Tickets)(Citation: Brining MimiKatz to Unix)(Citation: Kekeo) 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1558.001 - Steal or Forge Kerberos Tickets: Golden Ticket</strong></summary>
>
><br>
>
>>[T1558.001 MITRE Page](https://attack.mitre.org/techniques/T1558/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries who have the KRBTGT account password hash may forge Kerberos ticket-granting tickets (TGT), also known as a golden ticket.(Citation: AdSecurity Kerberos GT Aug 2015) Golden tickets enable adversaries to generate authentication material for any account in Active Directory.(Citation: CERT-EU Golden Ticket Protection) 
>> 
>> Using a golden ticket, adversaries are then able to request ticket granting service (TGS) tickets, which enable access to specific resources. Golden tickets require adversaries to interact with the Key Distribution Center (KDC) in order to obtain TGS.(Citation: ADSecurity Detecting Forged Tickets)
>> 
>> The KDC service runs all on domain controllers that are part of an Active Directory domain. KRBTGT is the Kerberos Key Distribution Center (KDC) service account and is responsible for encrypting and signing all Kerberos tickets.(Citation: ADSecurity Kerberos and KRBTGT) The KRBTGT password hash may be obtained using [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) and privileged access to a domain controller.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for anomalous Kerberos activity, such as malformed or blank fields in Windows logon/logoff events (Event ID 4624, 4672, 4634), RC4 encryption within TGTs, and TGS requests without preceding TGT requests.(Citation: ADSecurity Kerberos and KRBTGT)(Citation: CERT-EU Golden Ticket Protection)(Citation: Stealthbits Detect PtT 2019)
>> 
>> Monitor the lifetime of TGT tickets for values that differ from the default domain duration.(Citation: Microsoft Kerberos Golden Ticket)
>> 
>> Monitor for indications of [Pass the Ticket](https://attack.mitre.org/techniques/T1550/003) being used to move laterally. 
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Credential Request
>>-  Logon Session: Logon Session Metadata
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting</strong></summary>
>
><br>
>
>>[T1558.003 MITRE Page](https://attack.mitre.org/techniques/T1558/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may abuse a valid Kerberos ticket-granting ticket (TGT) or sniff network traffic to obtain a ticket-granting service (TGS) ticket that may be vulnerable to [Brute Force](https://attack.mitre.org/techniques/T1110).(Citation: Empire InvokeKerberoast Oct 2016)(Citation: AdSecurity Cracking Kerberos Dec 2015) 
>> 
>> Service principal names (SPNs) are used to uniquely identify each instance of a Windows service. To enable authentication, Kerberos requires that SPNs be associated with at least one service logon account (an account specifically tasked with running a service(Citation: Microsoft Detecting Kerberoasting Feb 2018)).(Citation: Microsoft SPN)(Citation: Microsoft SetSPN)(Citation: SANS Attacking Kerberos Nov 2014)(Citation: Harmj0y Kerberoast Nov 2016)
>> 
>> Adversaries possessing a valid Kerberos ticket-granting ticket (TGT) may request one or more Kerberos ticket-granting service (TGS) service tickets for any SPN from a domain controller (DC).(Citation: Empire InvokeKerberoast Oct 2016)(Citation: AdSecurity Cracking Kerberos Dec 2015) Portions of these tickets may be encrypted with the RC4 algorithm, meaning the Kerberos 5 TGS-REP etype 23 hash of the service account associated with the SPN is used as the private key and is thus vulnerable to offline [Brute Force](https://attack.mitre.org/techniques/T1110) attacks that may expose plaintext credentials.(Citation: AdSecurity Cracking Kerberos Dec 2015)(Citation: Empire InvokeKerberoast Oct 2016) (Citation: Harmj0y Kerberoast Nov 2016)
>> 
>> This same behavior could be executed using service tickets captured from network traffic.(Citation: AdSecurity Cracking Kerberos Dec 2015)
>> 
>> Cracked hashes may enable [Persistence](https://attack.mitre.org/tactics/TA0003), [Privilege Escalation](https://attack.mitre.org/tactics/TA0004), and [Lateral Movement](https://attack.mitre.org/tactics/TA0008) via access to [Valid Accounts](https://attack.mitre.org/techniques/T1078).(Citation: SANS Attacking Kerberos Nov 2014)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests. Particularly investigate irregular patterns of activity (ex: accounts making numerous requests, Event ID 4769, within a small time frame, especially if they also request RC4 encryption [Type 0x17]).(Citation: Microsoft Detecting Kerberoasting Feb 2018)(Citation: AdSecurity Cracking Kerberos Dec 2015)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Active Directory: Active Directory Credential Request
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1558.002 - Steal or Forge Kerberos Tickets: Silver Ticket</strong></summary>
>
><br>
>
>>[T1558.002 MITRE Page](https://attack.mitre.org/techniques/T1558/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries who have the password hash of a target service account (e.g. SharePoint, MSSQL) may forge Kerberos ticket granting service (TGS) tickets, also known as silver tickets. Kerberos TGS tickets are also known as service tickets.(Citation: ADSecurity Silver Tickets)
>> 
>> Silver tickets are more limited in scope in than golden tickets in that they only enable adversaries to access a particular resource (e.g. MSSQL) and the system that hosts the resource; however, unlike golden tickets, adversaries with the ability to forge silver tickets are able to create TGS tickets without interacting with the Key Distribution Center (KDC), potentially making detection more difficult.(Citation: ADSecurity Detecting Forged Tickets)
>> 
>> Password hashes for target services may be obtained using [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) or [Kerberoasting](https://attack.mitre.org/techniques/T1558/003).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for anomalous Kerberos activity, such as malformed or blank fields in Windows logon/logoff events (Event ID 4624, 4634, 4672).(Citation: ADSecurity Detecting Forged Tickets) 
>> 
>> Monitor for unexpected processes interacting with lsass.exe.(Citation: Medium Detecting Attempts to Steal Passwords from Memory) Common credential dumpers such as Mimikatz access the LSA Subsystem Service (LSASS) process by opening the process, locating the LSA secrets key, and decrypting the sections in memory where credential details, including Kerberos tickets, are stored.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Logon Session: Logon Session Metadata
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1552 - Unsecured Credentials</summary>

>[T1552 MITRE Page](https://attack.mitre.org/techniques/T1552)
>
><details><summary>Description</summary>
>
> Adversaries may search compromised systems to find and obtain insecurely stored credentials. These credentials can be stored and/or misplaced in many locations on a system, including plaintext files (e.g. [Bash History](https://attack.mitre.org/techniques/T1552/003)), operating system or application-specific repositories (e.g. [Credentials in Registry](https://attack.mitre.org/techniques/T1552/002)),  or other specialized files/artifacts (e.g. [Private Keys](https://attack.mitre.org/techniques/T1552/004)).(Citation: Brining MimiKatz to Unix)
></details>
>
><details><summary>Detection</summary>
>
> While detecting adversaries accessing credentials may be difficult without knowing they exist in the environment, it may be possible to detect adversary use of credentials they have obtained. Monitor the command-line arguments of executing processes for suspicious words or regular expressions that may indicate searching for a password (for example: password, pwd, login, secure, or credentials). See [Valid Accounts](https://attack.mitre.org/techniques/T1078) for more information.
> 
> Monitor for suspicious file access activity, specifically indications that a process is reading multiple files in a short amount of time and/or using command-line arguments  indicative of searching for credential material (ex: regex patterns). These may be indicators of automated/scripted credential access behavior.
> 
> Monitoring when the user's <code>.bash_history</code> is read can help alert to suspicious activity. While users do typically rely on their history of commands, they often access this history through other utilities like "history" instead of commands like <code>cat ~/.bash_history</code>.
> 
> Additionally, monitor processes for applications that can be used to query the Registry, such as [Reg](https://attack.mitre.org/software/S0075), and collect command parameters that may indicate credentials are being searched. Correlate activity with related suspicious behavior that may indicate an active intrusion to reduce false positives.
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Command: Command Execution
>-  File: File Access
>-  Process: Process Creation
>-  User Account: User Account Authentication
>-  Windows Registry: Windows Registry Key Access
></details>
>
><details><summary>SPL</summary>
>
>```spl
>
>```
></details>

><details><summary><strong>T1552.003 - Unsecured Credentials: Bash History</strong></summary>
>
><br>
>
>>[T1552.003 MITRE Page](https://attack.mitre.org/techniques/T1552/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search the bash command history on compromised systems for insecurely stored credentials. Bash keeps track of the commands users type on the command-line with the "history" utility. Once a user logs out, the history is flushed to the user’s <code>.bash_history</code> file. For each user, this file resides at the same location: <code>~/.bash_history</code>. Typically, this file keeps track of the user’s last 500 commands. Users often type usernames and passwords on the command-line as parameters to programs, which then get saved to this file when they log out. Adversaries can abuse this by looking through the file for potential credentials. (Citation: External to DA, the OS X Way)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitoring when the user's <code>.bash_history</code> is read can help alert to suspicious activity. While users do typically rely on their history of commands, they often access this history through other utilities like "history" instead of commands like <code>cat ~/.bash_history</code>.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.008 - Unsecured Credentials: Chat Messages</strong></summary>
>
><br>
>
>>[T1552.008 MITRE Page](https://attack.mitre.org/techniques/T1552/008)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may directly collect unsecured credentials stored or passed through user communication services. Credentials may be sent and stored in user chat communication applications such as email, chat services like Slack or Teams, collaboration tools like Jira or Trello, and any other services that support user communication. Users may share various forms of credentials (such as usernames and passwords, API keys, or authentication tokens) on private or public corporate internal communications channels.
>> 
>> Rather than accessing the stored chat logs (i.e., [Credentials In Files](https://attack.mitre.org/techniques/T1552/001)), adversaries may directly access credentials within these services on the user endpoint, through servers hosting the services, or through administrator portals for cloud hosted services. Adversaries may also compromise integration tools like Slack Workflows to automatically search through messages to extract user credentials. These credentials may then be abused to perform follow-on activities such as lateral movement or privilege escalation (Citation: Slack Security Risks).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> None
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Application Log: Application Log Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.005 - Unsecured Credentials: Cloud Instance Metadata API</strong></summary>
>
><br>
>
>>[T1552.005 MITRE Page](https://attack.mitre.org/techniques/T1552/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to access the Cloud Instance Metadata API to collect credentials and other sensitive data.
>> 
>> Most cloud service providers support a Cloud Instance Metadata API which is a service provided to running virtual instances that allows applications to access information about the running virtual instance. Available information generally includes name, security group, and additional metadata including sensitive data such as credentials and UserData scripts that may contain additional secrets. The Instance Metadata API is provided as a convenience to assist in managing applications and is accessible by anyone who can access the instance.(Citation: AWS Instance Metadata API) A cloud metadata API has been used in at least one high profile compromise.(Citation: Krebs Capital One August 2019)
>> 
>> If adversaries have a presence on the running virtual instance, they may query the Instance Metadata API directly to identify credentials that grant access to additional resources. Additionally, adversaries may exploit a Server-Side Request Forgery (SSRF) vulnerability in a public facing web proxy that allows them to gain access to the sensitive information via a request to the Instance Metadata API.(Citation: RedLock Instance Metadata API 2018)
>> 
>> The de facto standard across cloud service providers is to host the Instance Metadata API at <code>http[:]//169.254.169.254</code>.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor access to the Instance Metadata API and look for anomalous queries.
>> 
>> It may be possible to detect adversary use of credentials they have obtained such as in [Valid Accounts](https://attack.mitre.org/techniques/T1078).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.007 - Unsecured Credentials: Container API</strong></summary>
>
><br>
>
>>[T1552.007 MITRE Page](https://attack.mitre.org/techniques/T1552/007)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather credentials via APIs within a containers environment. APIs in these environments, such as the Docker API and Kubernetes APIs, allow a user to remotely manage their container resources and cluster components.(Citation: Docker API)(Citation: Kubernetes API)
>> 
>> An adversary may access the Docker API to collect logs that contain credentials to cloud, container, and various other resources in the environment.(Citation: Unit 42 Unsecured Docker Daemons) An adversary with sufficient permissions, such as via a pod's service account, may also use the Kubernetes API to retrieve credentials from the Kubernetes API server. These credentials may include those needed for Docker API authentication or secrets from Kubernetes cluster components. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Establish centralized logging for the activity of container and Kubernetes cluster components. Monitor logs for actions that could be taken to gather credentials to container and cloud infrastructure, including the use of discovery API calls by new or unexpected users and APIs that access Docker logs.
>> 
>> It may be possible to detect adversary use of credentials they have obtained such as in [Valid Accounts](https://attack.mitre.org/techniques/T1078).
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  User Account: User Account Authentication
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.001 - Unsecured Credentials: Credentials In Files</strong></summary>
>
><br>
>
>>[T1552.001 MITRE Page](https://attack.mitre.org/techniques/T1552/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. These can be files created by users to store their own credentials, shared credential stores for a group of individuals, configuration files containing passwords for a system or service, or source code/binary files containing embedded passwords.
>> 
>> It is possible to extract passwords from backups or saved virtual machines through [OS Credential Dumping](https://attack.mitre.org/techniques/T1003).(Citation: CG 2014) Passwords may also be obtained from Group Policy Preferences stored on the Windows Domain Controller.(Citation: SRD GPP)
>> 
>> In cloud and/or containerized environments, authenticated user and service account credentials are often stored in local configuration and credential files.(Citation: Unit 42 Hildegard Malware) They may also be found as parameters to deployment commands in container logs.(Citation: Unit 42 Unsecured Docker Daemons) In some cases, these files can be copied and reused on another machine or the contents can be read and then used to authenticate without needing to copy any files.(Citation: Specter Ops - Cloud Credential Storage)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> While detecting adversaries accessing these files may be difficult without knowing they exist in the first place, it may be possible to detect adversary use of credentials they have obtained. Monitor the command-line arguments of executing processes for suspicious words or regular expressions that may indicate searching for a password (for example: password, pwd, login, secure, or credentials). See [Valid Accounts](https://attack.mitre.org/techniques/T1078) for more information.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>>-  Process: Process Creation
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.002 - Unsecured Credentials: Credentials in Registry</strong></summary>
>
><br>
>
>>[T1552.002 MITRE Page](https://attack.mitre.org/techniques/T1552/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search the Registry on compromised systems for insecurely stored credentials. The Windows Registry stores configuration information that can be used by the system or other programs. Adversaries may query the Registry looking for credentials and passwords that have been stored for use by other programs or services. Sometimes these credentials are used for automatic logons.
>> 
>> Example commands to find Registry keys related to password information: (Citation: Pentestlab Stored Credentials)
>> 
>> * Local Machine Hive: <code>reg query HKLM /f password /t REG_SZ /s</code>
>> * Current User Hive: <code>reg query HKCU /f password /t REG_SZ /s</code>
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor processes for applications that can be used to query the Registry, such as [Reg](https://attack.mitre.org/software/S0075), and collect command parameters that may indicate credentials are being searched. Correlate activity with related suspicious behavior that may indicate an active intrusion to reduce false positives.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  Process: Process Creation
>>-  Windows Registry: Windows Registry Key Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.006 - Unsecured Credentials: Group Policy Preferences</strong></summary>
>
><br>
>
>>[T1552.006 MITRE Page](https://attack.mitre.org/techniques/T1552/006)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may attempt to find unsecured credentials in Group Policy Preferences (GPP). GPP are tools that allow administrators to create domain policies with embedded credentials. These policies allow administrators to set local accounts.(Citation: Microsoft GPP 2016)
>> 
>> These group policies are stored in SYSVOL on a domain controller. This means that any domain user can view the SYSVOL share and decrypt the password (using the AES key that has been made public).(Citation: Microsoft GPP Key)
>> 
>> The following tools and scripts can be used to gather and decrypt the password file from Group Policy Preference XML files:
>> 
>> * Metasploit’s post exploitation module: <code>post/windows/gather/credentials/gpp</code>
>> * Get-GPPPassword(Citation: Obscuresecurity Get-GPPPassword)
>> * gpprefdecrypt.py
>> 
>> On the SYSVOL share, adversaries may use the following command to enumerate potential GPP XML files: <code>dir /s * .xml</code>
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for attempts to access SYSVOL that involve searching for XML files. 
>> 
>> Deploy a new XML file with permissions set to Everyone:Deny and monitor for Access Denied errors.(Citation: ADSecurity Finding Passwords in SYSVOL)
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1552.004 - Unsecured Credentials: Private Keys</strong></summary>
>
><br>
>
>>[T1552.004 MITRE Page](https://attack.mitre.org/techniques/T1552/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search for private key certificate files on compromised systems for insecurely stored credentials. Private cryptographic keys and certificates are used for authentication, encryption/decryption, and digital signatures.(Citation: Wikipedia Public Key Crypto) Common key and certificate file extensions include: .key, .pgp, .gpg, .ppk., .p12, .pem, .pfx, .cer, .p7b, .asc. 
>> 
>> Adversaries may also look in common key directories, such as <code>~/.ssh</code> for SSH keys on * nix-based systems or <code>C:&#92;Users&#92;(username)&#92;.ssh&#92;</code> on Windows. Adversary tools may also search compromised systems for file extensions relating to cryptographic keys and certificates.(Citation: Kaspersky Careto)(Citation: Palo Alto Prince of Persia)
>> 
>> When a device is registered to Entra ID, a device key and a transport key are generated and used to verify the device’s identity.(Citation: Microsoft Primary Refresh Token) An adversary with access to the device may be able to export the keys in order to impersonate the device.(Citation: AADInternals Azure AD Device Identities)
>> 
>> On network devices, private keys may be exported via [Network Device CLI](https://attack.mitre.org/techniques/T1059/008) commands such as `crypto pki export`.(Citation: cisco_deploy_rsa_keys) 
>> 
>> Some private keys require a password or passphrase for operation, so an adversary may also use [Input Capture](https://attack.mitre.org/techniques/T1056) for keylogging or attempt to [Brute Force](https://attack.mitre.org/techniques/T1110) the passphrase off-line. These private keys can be used to authenticate to [Remote Services](https://attack.mitre.org/techniques/T1021) like SSH or for use in decrypting other collected files such as email.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor access to files and directories related to cryptographic keys and certificates as a means for potentially detecting access patterns that may indicate collection and exfiltration activity. Collect authentication logs and look for potentially abnormal activity that may indicate improper use of keys or certificates for remote authentication. For network infrastructure devices, collect AAA logging to monitor for private keys being exported.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Command: Command Execution
>>-  File: File Access
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>
>>```
>></details>
></details>
>