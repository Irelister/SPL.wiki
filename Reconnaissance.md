The adversary is trying to gather information they can use to plan future operations.

Reconnaissance consists of techniques that involve adversaries actively or passively gathering information that can be used to support targeting. Such information may include details of the victim organization, infrastructure, or staff/personnel. This information can be leveraged by the adversary to aid in other phases of the adversary lifecycle, such as using gathered information to plan and execute Initial Access, to scope and prioritize post-compromise objectives, or to drive and lead further Reconnaissance efforts.

[Reconnaissance MITRE Page](https://attack.mitre.org/tactics/TA0043)

<details><summary>T1595 - Active Scanning</summary>

>[T1595 MITRE Page](https://attack.mitre.org/techniques/T1595)
>
><details><summary>Description</summary>
>
> Adversaries may execute active reconnaissance scans to gather information that can be used during targeting. Active scans are those where the adversary probes victim infrastructure via network traffic, as opposed to other forms of reconnaissance that do not involve direct interaction.
> 
> Adversaries may perform different forms of active scanning depending on what information they seek to gather. These scans can also be performed in various ways, including using native features of network protocols such as ICMP.(Citation: Botnet Scan)(Citation: OWASP Fingerprinting) Information from these scans may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190)).
></details>
>
><details><summary>Detection</summary>
>
> Monitor for suspicious network traffic that could be indicative of scanning, such as large quantities originating from a single source (especially if the source is known to be associated with an adversary/botnet). Analyzing web metadata may also reveal artifacts that can be attributed to potentially malicious activity, such as referer or user-agent string HTTP/S fields.
> 
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
># Reconnaissance via External Scanning
>index=bro sourcetype=corelight_conn | stats dc(id.resp_p) as port_count by id.orig_h | where port_count > 20
>
># Unusual Ports Accessed
>index=bro sourcetype=corelight_conn | search id.orig_h!=10.* AND id.orig_h!=192.168.* | stats count by id.orig_h, id.resp_p | where count > 10 AND id.resp_p NOT IN (80, 443, 53)
>
># Frequent Inbound Connections to Honeypot or Deception Assets
>index=network sourcetype=conn_logs dest_ip=DECOY_IP | stats count by src_ip | where count > 5
>
>```
></details>

><details><summary><strong>T1595.001 - Active Scanning: Scanning IP Blocks</strong></summary>
>
><br>
>
>>[T1595.001 MITRE Page](https://attack.mitre.org/techniques/T1595/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may scan victim IP blocks to gather information that can be used during targeting. Public IP addresses may be allocated to organizations by block, or a range of sequential addresses.
>> 
>> Adversaries may scan IP blocks in order to [Gather Victim Network Information](https://attack.mitre.org/techniques/T1590), such as which IP addresses are actively in use as well as more detailed information about hosts assigned these addresses. Scans may range from simple pings (ICMP requests and responses) to more nuanced scans that may reveal host software/versions via server banners or other network artifacts.(Citation: Botnet Scan) Information from these scans may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious network traffic that could be indicative of scanning, such as large quantities originating from a single source (especially if the source is known to be associated with an adversary/botnet).
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
>># IP Range Scanning from Single Source
>>index=bro sourcetype=corelight_conn | stats dc(id.resp_h) as dest_count by id.orig_h | where dest_count > 50
>>
>># Sequential IP Address Targeting
>>index=zeek sourcetype=corelight_conn | eval octet=split(id.resp_h, ".") | eval last_octet=mvindex(octet, 3) | stats values(last_octet) as octets by id.orig_h | where mvcount(octets) > 20
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1595.002 - Active Scanning: Vulnerability Scanning</strong></summary>
>
><br>
>
>>[T1595.002 MITRE Page](https://attack.mitre.org/techniques/T1595/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may scan victims for vulnerabilities that can be used during targeting. Vulnerability scans typically check if the configuration of a target host/application (ex: software and version) potentially aligns with the target of a specific exploit the adversary may seek to use.
>> 
>> These scans may also include more broad attempts to [Gather Victim Host Information](https://attack.mitre.org/techniques/T1592) that can be used to identify more commonly known, exploitable vulnerabilities. Vulnerability scans typically harvest running software and version numbers via server banners, listening ports, or other network artifacts.(Citation: OWASP Vuln Scanning) Information from these scans may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious network traffic that could be indicative of scanning, such as large quantities originating from a single source (especially if the source is known to be associated with an adversary/botnet). Analyzing web metadata may also reveal artifacts that can be attributed to potentially malicious activity, such as referer or user-agent string HTTP/S fields.
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
>># Nmap or Vulnerability Scanner User-Agent
>>index=zeek sourcetype=corelight_http | search user_agent IN ("Mozilla/5.0 (compatible; Nmap Scripting Engine)", "Nikto", "Nessus")
>>
>># Multiple Vulnerability Checks to Same Host
>>index=corelight sourcetype=corelight_http | stats dc(uri) as unique_uris by id.orig_h, id.resp_h | where unique_uris > 15
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1595.003 - Active Scanning: Wordlist Scanning</strong></summary>
>
><br>
>
>>[T1595.003 MITRE Page](https://attack.mitre.org/techniques/T1595/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may iteratively probe infrastructure using brute-forcing and crawling techniques. While this technique employs similar methods to [Brute Force](https://attack.mitre.org/techniques/T1110), its goal is the identification of content and infrastructure rather than the discovery of valid credentials. Wordlists used in these scans may contain generic, commonly used names and file extensions or terms specific to a particular software. Adversaries may also create custom, target-specific wordlists using data gathered from other Reconnaissance techniques (ex: [Gather Victim Org Information](https://attack.mitre.org/techniques/T1591), or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).
>> 
>> For example, adversaries may use web content discovery tools such as Dirb, DirBuster, and GoBuster and generic or custom wordlists to enumerate a website’s pages and directories.(Citation: ClearSky Lebanese Cedar Jan 2021) This can help them to discover old, vulnerable pages or hidden administrative portals that could become the target of further operations (ex: [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190) or [Brute Force](https://attack.mitre.org/techniques/T1110)).  
>> 
>> As cloud storage solutions typically use globally unique names, adversaries may also use target-specific wordlists and tools such as s3recon and GCPBucketBrute to enumerate public and private buckets on cloud infrastructure.(Citation: S3Recon GitHub)(Citation: GCPBucketBrute) Once storage objects are discovered, adversaries may leverage [Data from Cloud Storage](https://attack.mitre.org/techniques/T1530) to access valuable information that can be exfiltrated or used to escalate privileges and move laterally. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious network traffic that could be indicative of scanning, such as large quantities originating from a single source (especially if the source is known to be associated with an adversary/botnet). Monitor for access to S3 buckets, especially those that are not intended to be publicly accessible. 
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. 
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
>># Common Web Brute Forcing Paths
>>index=zeek sourcetype=corelight_http | search uri IN ("/admin", "/login", "/wp-login.php", "/phpmyadmin")
>>
>># Multiple 404 Errors from Single IP
>>index=zeek sourcetype=corelight_http status_code=404 | stats count by id.orig_h | where count > 20
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1592 - Gather Victim Host Information</summary>

>[T1592 MITRE Page](https://attack.mitre.org/techniques/T1592)
>
><details><summary>Description</summary>
>
> Adversaries may gather information about the victim's hosts that can be used during targeting. Information about hosts may include a variety of details, including administrative data (ex: name, assigned IP, functionality, etc.) as well as specifics regarding its configuration (ex: operating system, language, etc.).
> 
> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Adversaries may also compromise sites then include malicious content designed to collect host information from visitors.(Citation: ATT ScanBox) Information about hosts may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195) or [External Remote Services](https://attack.mitre.org/techniques/T1133)).
> 
> Adversaries may also gather victim host information via User-Agent HTTP headers, which are sent to a server to identify the application, operating system, vendor, and/or version of the requesting user agent. This can be used to inform the adversary’s follow-on action. For example, adversaries may check user agents for the requesting operating system, then only serve malware for target operating systems while ignoring others.(Citation: TrellixQakbot)
></details>
>
><details><summary>Detection</summary>
>
> Internet scanners may be used to look for patterns associated with malicious content designed to collect host information from visitors.(Citation: ThreatConnect Infrastructure Dec 2020)(Citation: ATT ScanBox)
> 
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- Internet Scan: Response Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Multiple WHOIS Requests from Internal Host
>index=network sourcetype=bro_dns OR sourcetype=corelight_dns | search query="whois.*" | stats count by id.orig_h | where count > 5
>
># External Access to Public Employee Directories
>index=proxy sourcetype=squid OR sourcetype=web_proxy | search uri_domain IN ("linkedin.com", "zoominfo.com", "rocketreach.co") | stats count by src_ip, uri_domain
>
># Unusual DNS Queries to Personal Data Aggregator Domains
>index=bro sourcetype=corelight_dns | search query IN ("*.spokeo.com", "*.pipl.com", "*.whitepages.com") | stats count by id.orig_h, query
>
>```
></details>

><details><summary><strong>T1592.004 - Gather Victim Host Information: Client Configurations</strong></summary>
>
><br>
>
>>[T1592.004 MITRE Page](https://attack.mitre.org/techniques/T1592/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's client configurations that can be used during targeting. Information about client configurations may include a variety of details and settings, including operating system/version, virtualization, architecture (ex: 32 or 64 bit), language, and/or time zone.
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) (ex: listening ports, server banners, user agent strings) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Adversaries may also compromise sites then include malicious content designed to collect host information from visitors.(Citation: ATT ScanBox) Information about the client configurations may also be exposed to adversaries via online or other accessible data sets (ex: job postings, network maps, assessment reports, resumes, or purchase invoices). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195) or [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Internet scanners may be used to look for patterns associated with malicious content designed to collect client configuration information from visitors.(Citation: ThreatConnect Infrastructure Dec 2020)(Citation: ATT ScanBox)
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Internet Scan: Response Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1592.003 - Gather Victim Host Information: Firmware</strong></summary>
>
><br>
>
>>[T1592.003 MITRE Page](https://attack.mitre.org/techniques/T1592/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's host firmware that can be used during targeting. Information about host firmware may include a variety of details such as type and versions on specific hosts, which may be used to infer more information about hosts in the environment (ex: configuration, purpose, age/patch level, etc.).
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about host firmware may only be exposed to adversaries via online or other accessible data sets (ex: job postings, network maps, assessment reports, resumes, or purchase invoices).(Citation: ArsTechnica Intel) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195) or [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1592.001 - Gather Victim Host Information: Hardware</strong></summary>
>
><br>
>
>>[T1592.001 MITRE Page](https://attack.mitre.org/techniques/T1592/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's host hardware that can be used during targeting. Information about hardware infrastructure may include a variety of details such as types and versions on specific hosts, as well as the presence of additional components that might be indicative of added defensive protections (ex: card/biometric readers, dedicated encryption hardware, etc.).
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) (ex: hostnames, server banners, user agent strings) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Adversaries may also compromise sites then include malicious content designed to collect host information from visitors.(Citation: ATT ScanBox) Information about the hardware infrastructure may also be exposed to adversaries via online or other accessible data sets (ex: job postings, network maps, assessment reports, resumes, or purchase invoices). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Compromise Hardware Supply Chain](https://attack.mitre.org/techniques/T1195/003) or [Hardware Additions](https://attack.mitre.org/techniques/T1200)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Internet scanners may be used to look for patterns associated with malicious content designed to collect host hardware information from visitors.(Citation: ThreatConnect Infrastructure Dec 2020)(Citation: ATT ScanBox)
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Internet Scan: Response Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Company Info Pages
>>index=web sourcetype=web_proxy OR sourcetype=squid | search uri_domain IN ("linkedin.com/company", "crunchbase.com/organization", "bloomberg.com/profile/company") | stats count by src_ip, uri_domain
>>
>># Scraping of Company Contact Information
>>index=web sourcetype=web_proxy OR sourcetype=corelight_http | search uri_path IN ("/about", "/contact", "/leadership", "/team") | stats count by src_ip, uri_path | where count > 10
>>
>># DNS Queries to Internal Company Subdomains
>>index=bro sourcetype=corelight_dns | search query="*.internal.corpdomain.com" | stats count by id.orig_h, query
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1592.002 - Gather Victim Host Information: Software</strong></summary>
>
><br>
>
>>[T1592.002 MITRE Page](https://attack.mitre.org/techniques/T1592/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's host software that can be used during targeting. Information about installed software may include a variety of details such as types and versions on specific hosts, as well as the presence of additional components that might be indicative of added defensive protections (ex: antivirus, SIEMs, etc.).
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) (ex: listening ports, server banners, user agent strings) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Adversaries may also compromise sites then include malicious content designed to collect host information from visitors.(Citation: ATT ScanBox) Information about the installed software may also be exposed to adversaries via online or other accessible data sets (ex: job postings, network maps, assessment reports, resumes, or purchase invoices). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or for initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195) or [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Internet scanners may be used to look for patterns associated with malicious content designed to collect host software information from visitors.(Citation: ThreatConnect Infrastructure Dec 2020)(Citation: ATT ScanBox)
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- Internet Scan: Response Content
>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Employee Directory Pages
>>index=web sourcetype=web_proxy OR sourcetype=corelight_http | search uri_path IN ("/team", "/staff", "/employees", "/leadership") | stats count by src_ip, uri_path | where count > 10
>>
>># External Lookups on Professional Networking Sites
>>index=web sourcetype=web_proxy OR sourcetype=squid | search uri_domain="linkedin.com" AND uri_path="/in/" | stats count by src_ip, uri_path
>>
>># Search Engine Queries for Employee Lists
>>index=web sourcetype=web_proxy | search uri_query="site:linkedin.com AND company_name" | stats count by src_ip, uri_query
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1589 - Gather Victim Identity Information</summary>

>[T1589 MITRE Page](https://attack.mitre.org/techniques/T1589)
>
><details><summary>Description</summary>
>
> Adversaries may gather information about the victim's identity that can be used during targeting. Information about identities may include a variety of details, including personal data (ex: employee names, email addresses, security question responses, etc.) as well as sensitive details such as credentials or multi-factor authentication (MFA) configurations.
> 
> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about users could also be enumerated via other active means (i.e. [Active Scanning](https://attack.mitre.org/techniques/T1595)) such as probing and analyzing responses from authentication services that may reveal valid usernames in a system or permitted MFA /methods associated with those usernames.(Citation: GrimBlog UsernameEnum)(Citation: Obsidian SSPR Abuse 2023) Information about victims may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: OPM Leak)(Citation: Register Deloitte)(Citation: Register Uber)(Citation: Detectify Slack Tokens)(Citation: Forbes GitHub Creds)(Citation: GitHub truffleHog)(Citation: GitHub Gitrob)(Citation: CNET Leaks)
> 
> Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566) or [Valid Accounts](https://attack.mitre.org/techniques/T1078)).
></details>
>
><details><summary>Detection</summary>
>
> Monitor for suspicious network traffic that could be indicative of probing for user information, such as large/iterative quantities of authentication requests originating from a single source (especially if the source is known to be associated with an adversary/botnet). Analyzing web metadata may also reveal artifacts that can be attributed to potentially malicious activity, such as referer or user-agent string HTTP/S fields.
> 
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
># External Requests to Identity Providers
>index=web sourcetype=web_proxy OR sourcetype=squid | search uri_domain IN ("login.microsoftonline.com", "accounts.google.com", "id.apple.com") | stats count by src_ip, uri_domain
>
># Multiple User-Agent Variants Accessing the Same Identity Resource
>index=web sourcetype=corelight_http | search uri_path IN ("/login", "/sso", "/auth") | stats dc(user_agent) as ua_count by src_ip, uri_path | where ua_count > 5
>
># Outbound Connections to People Aggregation Services
>index=web sourcetype=web_proxy | search uri_domain IN ("pipl.com", "truepeoplesearch.com", "whitepages.com") | stats count by src_ip, uri_domain
>
># Search Engine Queries for Personal Identity Data
>index=web sourcetype=web_proxy | search uri_query="intext:name OR username site:github.com" | stats count by src_ip, uri_query
>
>```
></details>

><details><summary><strong>T1589.001 - Gather Victim Identity Information: Credentials</strong></summary>
>
><br>
>
>>[T1589.001 MITRE Page](https://attack.mitre.org/techniques/T1589/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather credentials that can be used during targeting. Account credentials gathered by adversaries may be those directly associated with the target victim organization or attempt to take advantage of the tendency for users to use the same passwords across personal and business accounts.
>> 
>> Adversaries may gather credentials from potential victims in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Adversaries may also compromise sites then add malicious content designed to collect website authentication cookies from visitors.(Citation: ATT ScanBox) (Citation: Register Deloitte)(Citation: Register Uber)(Citation: Detectify Slack Tokens)(Citation: Forbes GitHub Creds)(Citation: GitHub truffleHog)(Citation: GitHub Gitrob)(Citation: CNET Leaks) Where multi-factor authentication (MFA) based on out-of-band communications is in use, adversaries may compromise a service provider to gain access to MFA codes and one-time passwords (OTP).(Citation: Okta Scatter Swine 2022)
>> 
>> Credential information may also be exposed to adversaries via leaks to online or other accessible data sets (ex: [Search Engines](https://attack.mitre.org/techniques/T1593/002), breach dumps, code repositories, etc.). Adversaries may purchase credentials from dark web markets, such as Russian Market and 2easy, or through access to Telegram channels that distribute logs from infostealer malware.(Citation: Bleeping Computer 2easy 2021)(Citation: SecureWorks Infostealers 2023)(Citation: Bleeping Computer Stealer Logs 2023)
>> 
>> Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Valid Accounts](https://attack.mitre.org/techniques/T1078)). 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Password Reset Pages
>>index=web sourcetype=web_proxy OR sourcetype=corelight_http | search uri_path IN ("/forgot-password", "/reset-password", "/account-recovery") | stats count by src_ip, uri_path | where count > 10
>>
>># Search Engine Queries for Leaked Credentials
>>index=web sourcetype=web_proxy | search uri_query IN ("site:pastebin.com password", "inurl:login filetype:log") | stats count by src_ip, uri_query
>>
>># Outbound Connections to Credential Dump Sites
>>index=web sourcetype=web_proxy | search uri_domain IN ("pastebin.com", "ghostbin.com", "termbin.com") | stats count by src_ip, uri_domain
>>
>># Access to Public GitHub Gists with Potential Credential Keywords
>>index=web sourcetype=web_proxy | search uri_domain="gist.github.com" OR uri_domain="raw.githubusercontent.com" | search uri_path="*password*" OR uri_path="*secret*" | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1589.002 - Gather Victim Identity Information: Email Addresses</strong></summary>
>
><br>
>
>>[T1589.002 MITRE Page](https://attack.mitre.org/techniques/T1589/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather email addresses that can be used during targeting. Even if internal instances exist, organizations may have public-facing email infrastructure and addresses for employees.
>> 
>> Adversaries may easily gather email addresses, since they may be readily available and exposed via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: HackersArise Email)(Citation: CNET Leaks) Email addresses could also be enumerated via more active means (i.e. [Active Scanning](https://attack.mitre.org/techniques/T1595)), such as probing and analyzing responses from authentication services that may reveal valid usernames in a system.(Citation: GrimBlog UsernameEnum) For example, adversaries may be able to enumerate email addresses in Office 365 environments by querying a variety of publicly available API endpoints, such as autodiscover and GetCredentialType.(Citation: GitHub Office 365 User Enumeration)(Citation: Azure Active Directory Reconnaisance)
>> 
>> Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Email Accounts](https://attack.mitre.org/techniques/T1586/002)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566) or [Brute Force](https://attack.mitre.org/techniques/T1110) via [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious network traffic that could be indicative of probing for email addresses and/or usernames, such as large/iterative quantities of authentication requests originating from a single source (especially if the source is known to be associated with an adversary/botnet). Analyzing web metadata may also reveal artifacts that can be attributed to potentially malicious activity, such as referer or user-agent string HTTP/S fields.
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
>># Search Engine Queries for Organization Email Addresses
>>index=web sourcetype=web_proxy | search uri_query="@example.com site:linkedin.com" | stats count by src_ip, uri_query
>>
>># Access to Email Harvesting Tools or Sites
>>index=web sourcetype=web_proxy | search uri_domain IN ("hunter.io", "email-format.com", "rocketreach.co") | stats count by src_ip, uri_domain
>>
>># Monitoring for Scraping Activity on Contact Pages
>>index=web sourcetype=corelight_http OR sourcetype=web_proxy | search uri_path IN ("/contact", "/about", "/team") | stats count by src_ip, uri_path | where count > 10
>>
>># Use of Automated Tools for Email Collection
>>index=web sourcetype=web_proxy | regex uri_path=".*(email|@).*" | stats count by src_ip, uri_path | where count > 50
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1589.003 - Gather Victim Identity Information: Employee Names</strong></summary>
>
><br>
>
>>[T1589.003 MITRE Page](https://attack.mitre.org/techniques/T1589/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather employee names that can be used during targeting. Employee names be used to derive email addresses as well as to help guide other reconnaissance efforts and/or craft more-believable lures.
>> 
>> Adversaries may easily gather employee names, since they may be readily available and exposed via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: OPM Leak) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566) or [Valid Accounts](https://attack.mitre.org/techniques/T1078)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Social Media Profiles
>>index=web sourcetype=web_proxy | search uri_domain IN ("facebook.com", "twitter.com", "instagram.com", "linkedin.com") | stats count by src_ip, uri_domain
>>
>># Frequent Access to Public Posts or User Content
>>index=web sourcetype=corelight_http | search uri_path IN ("/posts", "/status", "/photos", "/videos") | stats count by src_ip, uri_path | where count > 20
>>
>># Use of Social Media API Endpoints
>>index=web sourcetype=web_proxy | search uri_path IN ("/api/v1/users", "/api/v2/profile", "/api/followers") | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1590 - Gather Victim Network Information</summary>

>[T1590 MITRE Page](https://attack.mitre.org/techniques/T1590)
>
><details><summary>Description</summary>
>
> Adversaries may gather information about the victim's networks that can be used during targeting. Information about networks may include a variety of details, including administrative data (ex: IP ranges, domain names, etc.) as well as specifics regarding its topology and operations.
> 
> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about networks may also be exposed to adversaries via online or other accessible data sets (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)).(Citation: WHOIS)(Citation: DNS Dumpster)(Citation: Circl Passive DNS) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
></details>
>
><details><summary>Detection</summary>
>
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- None></details>
>
><details><summary>SPL</summary>
>
>```spl
># ARP Scanning Detected
>index=bro sourcetype=corelight_arp | stats count by id.orig_h, id.resp_h | where count > 100
>
># ICMP Sweep Detection
>index=bro sourcetype=corelight_icmp | stats dc(id.resp_h) as target_count by id.orig_h | where target_count > 20
>
># Port Scanning via SYN Packets
>index=bro sourcetype=corelight_conn | where tcp_flags="S" | stats dc(id.resp_p) as port_count by id.orig_h | where port_count > 50
>
># DNS Zone Transfer Attempt
>index=bro sourcetype=corelight_dns | search query_type="AXFR" | stats count by id.orig_h, query
>
>```
></details>

><details><summary><strong>T1590.002 - Gather Victim Network Information: DNS</strong></summary>
>
><br>
>
>>[T1590.002 MITRE Page](https://attack.mitre.org/techniques/T1590/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's DNS that can be used during targeting. DNS information may include a variety of details, including registered name servers as well as records that outline addressing for a target’s subdomains, mail servers, and other hosts. DNS MX, TXT, and SPF records may also reveal the use of third party cloud and SaaS providers, such as Office 365, G Suite, Salesforce, or Zendesk.(Citation: Sean Metcalf Twitter DNS Records)
>> 
>> Adversaries may gather this information in various ways, such as querying or otherwise collecting details via [DNS/Passive DNS](https://attack.mitre.org/techniques/T1596/001). DNS information may also be exposed to adversaries via online or other accessible data sets (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)).(Citation: DNS Dumpster)(Citation: Circl Passive DNS) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596), [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593), or [Active Scanning](https://attack.mitre.org/techniques/T1595)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>> 
>> Adversaries may also use DNS zone transfer (DNS query type AXFR) to collect all records from a misconfigured DNS server.(Citation: Trails-DNS)(Citation: DNS-CISA)(Citation: Alexa-dns)
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Port Scanning
>>index=bro sourcetype=corelight_conn | stats dc(id.resp_p) as dest_ports by id.orig_h | where dest_ports > 100
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1590.001 - Gather Victim Network Information: Domain Properties</strong></summary>
>
><br>
>
>>[T1590.001 MITRE Page](https://attack.mitre.org/techniques/T1590/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's network domain(s) that can be used during targeting. Information about domains and their properties may include a variety of details, including what domain(s) the victim owns as well as administrative data (ex: name, registrar, etc.) and more directly actionable information such as contacts (email addresses and phone numbers), business addresses, and name servers.
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about victim domains and their properties may also be exposed to adversaries via online or other accessible data sets (ex: [WHOIS](https://attack.mitre.org/techniques/T1596/002)).(Citation: WHOIS)(Citation: DNS Dumpster)(Citation: Circl Passive DNS) Where third-party cloud providers are in use, this information may also be exposed through publicly available API endpoints, such as GetUserRealm and autodiscover in Office 365 environments.(Citation: Azure Active Directory Reconnaisance)(Citation: Office 265 Azure Domain Availability) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596), [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593), or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># IP Address Scanning
>>index=bro sourcetype=corelight_conn | stats dc(id.resp_h) as dest_ips by id.orig_h | where dest_ips > 50
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1590.005 - Gather Victim Network Information: IP Addresses</strong></summary>
>
><br>
>
>>[T1590.005 MITRE Page](https://attack.mitre.org/techniques/T1590/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather the victim's IP addresses that can be used during targeting. Public IP addresses may be allocated to organizations by block, or a range of sequential addresses. Information about assigned IP addresses may include a variety of details, such as which IP addresses are in use. IP addresses may also enable an adversary to derive other details about a victim, such as organizational size, physical location(s), Internet service provider, and or where/how their publicly-facing infrastructure is hosted.
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about assigned IP addresses may also be exposed to adversaries via online or other accessible data sets (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)).(Citation: WHOIS)(Citation: DNS Dumpster)(Citation: Circl Passive DNS) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1590.006 - Gather Victim Network Information: Network Security Appliances</strong></summary>
>
><br>
>
>>[T1590.006 MITRE Page](https://attack.mitre.org/techniques/T1590/006)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's network security appliances that can be used during targeting. Information about network security appliances may include a variety of details, such as the existence and specifics of deployed firewalls, content filters, and proxies/bastion hosts. Adversaries may also target information about victim network-based intrusion detection systems (NIDS) or other appliances related to defensive cybersecurity operations.
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598).(Citation: Nmap Firewalls NIDS) Information about network security appliances may also be exposed to adversaries via online or other accessible data sets (ex: [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1590.004 - Gather Victim Network Information: Network Topology</strong></summary>
>
><br>
>
>>[T1590.004 MITRE Page](https://attack.mitre.org/techniques/T1590/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's network topology that can be used during targeting. Information about network topologies may include a variety of details, including the physical and/or logical arrangement of both external-facing and internal network environments. This information may also include specifics regarding network devices (gateways, routers, etc.) and other infrastructure.
>> 
>> Adversaries may gather this information in various ways, such as direct collection actions via [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about network topologies may also be exposed to adversaries via online or other accessible data sets (ex: [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: DNS Dumpster) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># DNS Zone Transfer
>>index=bro sourcetype=corelight_dns | search query_type="AXFR" | stats count by id.orig_h, query
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1590.003 - Gather Victim Network Information: Network Trust Dependencies</strong></summary>
>
><br>
>
>>[T1590.003 MITRE Page](https://attack.mitre.org/techniques/T1590/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's network trust dependencies that can be used during targeting. Information about network trusts may include a variety of details, including second or third-party organizations/domains (ex: managed service providers, contractors, etc.) that have connected (and potentially elevated) network access.
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about network trusts may also be exposed to adversaries via online or other accessible data sets (ex: [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)).(Citation: Pentesting AD Forests) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Network Service Scanning
>>index=bro sourcetype=corelight_conn | stats count by id.resp_h, id.orig_h, id.resp_p | eventstats dc(id.resp_p) as port_count by id.orig_h, id.resp_h | where port_count > 20
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1591 - Gather Victim Org Information</summary>

>[T1591 MITRE Page](https://attack.mitre.org/techniques/T1591)
>
><details><summary>Description</summary>
>
> Adversaries may gather information about the victim's organization that can be used during targeting. Information about an organization may include a variety of details, including the names of divisions/departments, specifics of business operations, as well as the roles and responsibilities of key employees.
> 
> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about an organization may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: ThreatPost Broadvoice Leak)(Citation: SEC EDGAR Search) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
></details>
>
><details><summary>Detection</summary>
>
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- None></details>
>
><details><summary>SPL</summary>
>
>```spl
># Access to Host Configuration Files
>index=web sourcetype=corelight_http OR sourcetype=web_proxy | search uri_path IN ("/etc/passwd", "/etc/hosts", "/proc/version") | stats count by src_ip, uri_path
>
># SMB or NetBIOS Host Enumeration
>index=network sourcetype=bro_smb OR sourcetype=corelight_smb | stats count by id.orig_h, id.resp_h, smb_command | where smb_command IN ("SessionSetup", "TreeConnect")
>
># SNMP Walk or Queries
>index=network sourcetype=snmp | stats count by src_ip, community_string | where count > 10
>
># Requests for System Information Pages
>index=web sourcetype=corelight_http | search uri_path IN ("/server-info", "/status", "/info") | stats count by src_ip, uri_path
>
>```
></details>

><details><summary><strong>T1591.002 - Gather Victim Org Information: Business Relationships</strong></summary>
>
><br>
>
>>[T1591.002 MITRE Page](https://attack.mitre.org/techniques/T1591/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's business relationships that can be used during targeting. Information about an organization’s business relationships may include a variety of details, including second or third-party organizations/domains (ex: managed service providers, contractors, etc.) that have connected (and potentially elevated) network access. This information may also reveal supply chains and shipment paths for the victim’s hardware and software resources.
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about business relationships may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: ThreatPost Broadvoice Leak) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195), [Drive-by Compromise](https://attack.mitre.org/techniques/T1189), or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Windows Registry Queries
>>index=sysmon EventCode=4663 ObjectName="*Registry*" | stats count by user, host, ObjectName
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1591.001 - Gather Victim Org Information: Determine Physical Locations</strong></summary>
>
><br>
>
>>[T1591.001 MITRE Page](https://attack.mitre.org/techniques/T1591/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather the victim's physical location(s) that can be used during targeting. Information about physical locations of a target organization may include a variety of details, including where key resources and infrastructure are housed. Physical locations may also indicate what legal jurisdiction and/or authorities the victim operates within.
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Physical locations of a target organization may also be exposed to adversaries via online or other accessible data sets (ex: [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594) or [Social Media](https://attack.mitre.org/techniques/T1593/001)).(Citation: ThreatPost Broadvoice Leak)(Citation: SEC EDGAR Search) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566) or [Hardware Additions](https://attack.mitre.org/techniques/T1200)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Windows Management Instrumentation (WMI) Queries
>>index=sysmon EventCode=4688 CommandLine="*wmic*" | stats count by host, user, CommandLine
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1591.003 - Gather Victim Org Information: Identify Business Tempo</strong></summary>
>
><br>
>
>>[T1591.003 MITRE Page](https://attack.mitre.org/techniques/T1591/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about the victim's business tempo that can be used during targeting. Information about an organization’s business tempo may include a variety of details, including operational hours/days of the week. This information may also reveal times/dates of purchases and shipments of the victim’s hardware and software resources.
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about business tempo may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: ThreatPost Broadvoice Leak) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199))
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># System Information Discovery Commands
>>index=sysmon EventCode=4688 CommandLine IN ("systeminfo", "hostname", "ver") | stats count by host, user, CommandLine
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1591.004 - Gather Victim Org Information: Identify Roles</strong></summary>
>
><br>
>
>>[T1591.004 MITRE Page](https://attack.mitre.org/techniques/T1591/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may gather information about identities and roles within the victim organization that can be used during targeting. Information about business roles may reveal a variety of targetable details, including identifiable information for key personnel as well as what data/resources they have access to.
>> 
>> Adversaries may gather this information in various ways, such as direct elicitation via [Phishing for Information](https://attack.mitre.org/techniques/T1598). Information about business roles may also be exposed to adversaries via online or other accessible data sets (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)).(Citation: ThreatPost Broadvoice Leak) Gathering this information may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Phishing](https://attack.mitre.org/techniques/T1566)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Requests for System Logs or Status Pages
>>index=web sourcetype=corelight_http | search uri_path IN ("/logs", "/status", "/healthcheck") | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1598 - Phishing for Information</summary>

>[T1598 MITRE Page](https://attack.mitre.org/techniques/T1598)
>
><details><summary>Description</summary>
>
> Adversaries may send phishing messages to elicit sensitive information that can be used during targeting. Phishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Phishing for information is different from [Phishing](https://attack.mitre.org/techniques/T1566) in that the objective is gathering data from the victim rather than executing malicious code.
> 
> All forms of phishing are electronically delivered social engineering. Phishing can be targeted, known as spearphishing. In spearphishing, a specific individual, company, or industry will be targeted by the adversary. More generally, adversaries can conduct non-targeted phishing, such as in mass credential harvesting campaigns.
> 
> Adversaries may also try to obtain information directly through the exchange of emails, instant messages, or other electronic conversation means.(Citation: ThreatPost Social Media Phishing)(Citation: TrendMictro Phishing)(Citation: PCMag FakeLogin)(Citation: Sophos Attachment)(Citation: GitHub Phishery) Victims may also receive phishing messages that direct them to call a phone number where the adversary attempts to collect confidential information.(Citation: Avertium callback phishing)
> 
> Phishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)) and/or sending multiple, seemingly urgent messages. Another way to accomplish this is by [Email Spoofing](https://attack.mitre.org/techniques/T1672)(Citation: Proofpoint-spoof) the identity of the sender, which can be used to fool both the human recipient as well as automated security tools.(Citation: cyberproof-double-bounce) 
> 
> Phishing for information may also involve evasive techniques, such as removing or manipulating emails or metadata/headers from compromised accounts being abused to send messages (e.g., [Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008)).(Citation: Microsoft OAuth Spam 2022)(Citation: Palo Alto Unit 42 VBA Infostealer 2014)
></details>
>
><details><summary>Detection</summary>
>
> Depending on the specific method of phishing, the detections can vary. Monitor for suspicious email activity, such as numerous accounts receiving messages from a single unusual/unknown sender. Filtering based on DKIM+SPF or header analysis can help detect when the email sender is spoofed.(Citation: Microsoft Anti Spoofing)(Citation: ACSC Email Spoofing)
> 
> When it comes to following links, monitor for references to uncategorized or known-bad sites. URL inspection within email (including expanding shortened links) can also help detect links leading to known malicious sites.
> 
> Monitor social media traffic for suspicious activity, including messages requesting information as well as abnormal file or data transfers (especially those involving unknown, or otherwise suspicious accounts).
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
>-  Network Traffic: Network Traffic Content
>-  Network Traffic: Network Traffic Flow
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Unusual Email Subject Patterns
>index=email sourcetype=mail_logs | search subject IN ("Request for Information", "Urgent Update", "Verify Account") | stats count by sender, recipient, subject
>
># High Volume of Email Links Clicked
>index=proxy sourcetype=web_proxy | search uri_query="phish" OR uri_query="login" | stats count by src_ip | where count > 10
>
># Emails Containing Suspicious Attachments
>index=email sourcetype=mail_logs | search attachment_extension IN ("exe", "scr", "js") | stats count by sender, recipient, attachment_extension
>
># Clicks on Known Phishing Domains
>index=proxy sourcetype=web_proxy | search uri_domain IN ("phishingsite.com", "maliciousdomain.net") | stats count by src_ip, uri_domain
>
>```
></details>

><details><summary><strong>T1598.002 - Phishing for Information: Spearphishing Attachment</strong></summary>
>
><br>
>
>>[T1598.002 MITRE Page](https://attack.mitre.org/techniques/T1598/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may send spearphishing messages with a malicious attachment to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)) and/or sending multiple, seemingly urgent messages.
>> 
>> All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries attach a file to the spearphishing email. In some cases, they may rely upon the recipient populating information, then returning the file.(Citation: Sophos Attachment)(Citation: GitHub Phishery) The text of the spearphishing email usually tries to give a plausible reason why the file should be filled-in, such as a request for information from a business associate. In other cases, adversaries may leverage techniques such as [HTML Smuggling](https://attack.mitre.org/techniques/T1027/006) to harvest user credentials via fake login portals.(Citation: Huntress HTML Smuggling 2024)
>> 
>> Adversaries may also use information from previous reconnaissance efforts (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)) to craft persuasive and believable lures.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious email activity, such as numerous accounts receiving messages from a single unusual/unknown sender. Filtering based on DKIM+SPF or header analysis can help detect when the email sender is spoofed.(Citation: Microsoft Anti Spoofing)(Citation: ACSC Email Spoofing)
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
>># Spearphishing Link
>>index=email sourcetype=mail_logs | search uri_domain IN ("maliciousdomain.net", "phishingsite.com") | stats count by sender, recipient, uri_domain
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1598.003 - Phishing for Information: Spearphishing Link</strong></summary>
>
><br>
>
>>[T1598.003 MITRE Page](https://attack.mitre.org/techniques/T1598/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may send spearphishing messages with a malicious link to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)) and/or sending multiple, seemingly urgent messages.
>> 
>> All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, the malicious emails contain links generally accompanied by social engineering text to coax the user to actively click or copy and paste a URL into a browser.(Citation: TrendMictro Phishing)(Citation: PCMag FakeLogin) The given website may be a clone of a legitimate site (such as an online or corporate login portal) or may closely resemble a legitimate site in appearance and have a URL containing elements from the real site. URLs may also be obfuscated by taking advantage of quirks in the URL schema, such as the acceptance of integer- or hexadecimal-based hostname formats and the automatic discarding of text before an “@” symbol: for example, `hxxp://google.com@1157586937`.(Citation: Mandiant URL Obfuscation 2023)
>> 
>> Adversaries may also embed “tracking pixels”, "web bugs", or "web beacons" within phishing messages to verify the receipt of an email, while also potentially profiling and tracking victim information such as IP address.(Citation: NIST Web Bug) (Citation: Ryte Wiki) These mechanisms often appear as small images (typically one pixel in size) or otherwise obfuscated objects and are typically delivered as HTML code containing a link to a remote server. (Citation: Ryte Wiki)(Citation: IAPP)
>> 
>> Adversaries may also be able to spoof a complete website using what is known as a "browser-in-the-browser" (BitB) attack. By generating a fake browser popup window with an HTML-based address bar that appears to contain a legitimate URL (such as an authentication portal), they may be able to prompt users to enter their credentials while bypassing typical URL verification methods.(Citation: ZScaler BitB 2020)(Citation: Mr. D0x BitB 2022)
>> 
>> Adversaries can use phishing kits such as `EvilProxy` and `Evilginx2` to perform adversary-in-the-middle phishing by proxying the connection between the victim and the legitimate website. On a successful login, the victim is redirected to the legitimate website, while the adversary captures their session cookie (i.e., [Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539)) in addition to their username and password. This may enable the adversary to then bypass MFA via [Web Session Cookie](https://attack.mitre.org/techniques/T1550/004).(Citation: Proofpoint Human Factor)
>> 
>> Adversaries may also send a malicious link in the form of Quick Response (QR) Codes (also known as “quishing”). These links may direct a victim to a credential phishing page.(Citation: QR-campaign-energy-firm) By using a QR code, the URL may not be exposed in the email and may thus go undetected by most automated email security scans.(Citation: qr-phish-agriculture) These QR codes may be scanned by or delivered directly  to a user’s mobile device (i.e., [Phishing](https://attack.mitre.org/techniques/T1660)), which may be less secure in several relevant ways.(Citation: qr-phish-agriculture) For example, mobile users may not be able to notice minor differences between genuine and credential harvesting websites due to mobile’s smaller form factor.
>> 
>> From the fake website, information is gathered in web forms and sent to the adversary. Adversaries may also use information from previous reconnaissance efforts (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)) to craft persuasive and believable lures.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor for suspicious email activity, such as numerous accounts receiving messages from a single unusual/unknown sender. Filtering based on DKIM+SPF or header analysis can help detect when the email sender is spoofed.(Citation: Microsoft Anti Spoofing)(Citation: ACSC Email Spoofing)
>> 
>> Monitor for references to uncategorized or known-bad sites. URL inspection within email (including expanding shortened links) can also help detect links leading to known malicious sites.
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
>># Spearphishing via Service
>>index=web sourcetype=web_proxy | search uri_domain IN ("linkedin.com", "slack.com", "teams.microsoft.com") | stats count by src_ip, uri_domain
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1598.001 - Phishing for Information: Spearphishing Service</strong></summary>
>
><br>
>
>>[T1598.001 MITRE Page](https://attack.mitre.org/techniques/T1598/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may send spearphishing messages via third-party services to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)) and/or sending multiple, seemingly urgent messages.
>> 
>> All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries send messages through various social media services, personal webmail, and other non-enterprise controlled services.(Citation: ThreatPost Social Media Phishing) These services are more likely to have a less-strict security policy than an enterprise. As with most kinds of spearphishing, the goal is to generate rapport with the target or get the target's interest in some way. Adversaries may create fake social media accounts and message employees for potential job opportunities. Doing so allows a plausible reason for asking about services, policies, and information about their environment. Adversaries may also use information from previous reconnaissance efforts (ex: [Social Media](https://attack.mitre.org/techniques/T1593/001) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)) to craft persuasive and believable lures.
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Monitor social media traffic for suspicious activity, including messages requesting information as well as abnormal file or data transfers (especially those involving unknown, or otherwise suspicious accounts).
>> 
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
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
>># Spearphishing Attachment
>>index=email sourcetype=mail_logs | search attachment_name IN ("invoice.doc", "invoice.xls", "payment.pdf") | stats count by sender, recipient, attachment_name
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1598.004 - Phishing for Information: Spearphishing Voice</strong></summary>
>
><br>
>
>>[T1598.004 MITRE Page](https://attack.mitre.org/techniques/T1598/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use voice communications to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: [Impersonation](https://attack.mitre.org/techniques/T1656)) and/or creating a sense of urgency or alarm for the recipient.
>> 
>> All forms of phishing are electronically delivered social engineering. In this scenario, adversaries use phone calls to elicit sensitive information from victims. Known as voice phishing (or "vishing"), these communications can be manually executed by adversaries, hired call centers, or even automated via robocalls. Voice phishers may spoof their phone number while also posing as a trusted entity, such as a business partner or technical support staff.(Citation: BOA Telephone Scams)
>> 
>> Victims may also receive phishing messages that direct them to call a phone number ("callback phishing") where the adversary attempts to collect confidential information.(Citation: Avertium callback phishing)
>> 
>> Adversaries may also use information from previous reconnaissance efforts (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593) or [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594)) to tailor pretexts to be even more persuasive and believable for the victim.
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
>># User-Submitted Content
>>index=web sourcetype=corelight_http | search uri_path IN ("/submit", "/contact", "/feedback") | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1597 - Search Closed Sources</summary>

>[T1597 MITRE Page](https://attack.mitre.org/techniques/T1597)
>
><details><summary>Description</summary>
>
> Adversaries may search and gather information about victims from closed (e.g., paid, private, or otherwise not freely available) sources that can be used during targeting. Information about victims may be available for purchase from reputable private sources and databases, such as paid subscriptions to feeds of technical/threat intelligence data. Adversaries may also purchase information from less-reputable sources such as dark web or cybercrime blackmarkets.(Citation: ZDNET Selling Data)
> 
> Adversaries may search in different closed databases depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Valid Accounts](https://attack.mitre.org/techniques/T1078)).
></details>
>
><details><summary>Detection</summary>
>
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- None></details>
>
><details><summary>SPL</summary>
>
>```spl
># Search Queries on Public Code Repositories
>index=web sourcetype=web_proxy | search uri_query IN ("password", "api_key", "secret") | search uri_domain IN ("github.com", "gitlab.com") | stats count by src_ip, uri_query, uri_domain
>
># Access to Public Issue Trackers or Bug Reports
>index=web sourcetype=web_proxy | search uri_domain IN ("jira.example.com", "bugs.example.com") | stats count by src_ip, uri_domain
>
># Downloads of Configuration or Script Files
>index=web sourcetype=corelight_http | search uri_path IN (*.sh, *.yml, *.conf) | stats count by src_ip, uri_path
>
># Queries for Database Credentials or Keys
>index=web sourcetype=web_proxy | search uri_query IN ("db_password", "db_user", "access_key") | stats count by src_ip, uri_query
>
>```
></details>

><details><summary><strong>T1597.002 - Search Closed Sources: Purchase Technical Data</strong></summary>
>
><br>
>
>>[T1597.002 MITRE Page](https://attack.mitre.org/techniques/T1597/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may purchase technical information about victims that can be used during targeting. Information about victims may be available for purchase within reputable private sources and databases, such as paid subscriptions to feeds of scan databases or other data aggregation services. Adversaries may also purchase information from less-reputable sources such as dark web or cybercrime blackmarkets.
>> 
>> Adversaries may purchase information about their already identified targets, or use purchased data to discover opportunities for successful breaches. Threat actors may gather various technical details from purchased data, including but not limited to employee contact information, credentials, or specifics regarding a victim’s infrastructure.(Citation: ZDNET Selling Data) Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Valid Accounts](https://attack.mitre.org/techniques/T1078)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Public Bug Trackers
>>index=web sourcetype=web_proxy | search uri_domain IN ("jira.example.com", "bugs.example.com") | stats count by src_ip, uri_domain
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1597.001 - Search Closed Sources: Threat Intel Vendors</strong></summary>
>
><br>
>
>>[T1597.001 MITRE Page](https://attack.mitre.org/techniques/T1597/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search private data from threat intelligence vendors for information that can be used during targeting. Threat intelligence vendors may offer paid feeds or portals that offer more data than what is publicly reported. Although sensitive details (such as customer names and other identifiers) may be redacted, this information may contain trends regarding breaches such as target industries, attribution claims, and successful TTPs/countermeasures.(Citation: D3Secutrity CTI Feeds)
>> 
>> Adversaries may search in private threat intelligence vendor data to gather actionable information. Threat actors may seek information/indicators gathered about their own campaigns, as well as those conducted by other adversaries that may align with their target industries, capabilities/objectives, or other operational concerns. Information reported by vendors may also reveal opportunities other forms of reconnaissance (ex: [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190) or [External Remote Services](https://attack.mitre.org/techniques/T1133)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># GitHub Repository Searches
>>index=web sourcetype=web_proxy | search uri_domain="github.com" AND uri_query IN ("password", "secret", "token") | stats count by src_ip, uri_query
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1596 - Search Open Technical Databases</summary>

>[T1596 MITRE Page](https://attack.mitre.org/techniques/T1596)
>
><details><summary>Description</summary>
>
> Adversaries may search freely available technical databases for information about victims that can be used during targeting. Information about victims may be available in online databases and repositories, such as registrations of domains/certificates as well as public collections of network data/artifacts gathered from traffic and/or scans.(Citation: WHOIS)(Citation: DNS Dumpster)(Citation: Circl Passive DNS)(Citation: Medium SSL Cert)(Citation: SSLShopper Lookup)(Citation: DigitalShadows CDN)(Citation: Shodan)
> 
> Adversaries may search in different open databases depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
></details>
>
><details><summary>Detection</summary>
>
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- None></details>
>
><details><summary>SPL</summary>
>
>```spl
># Automated Website Crawling
>index=web sourcetype=corelight_http OR sourcetype=web_proxy | stats count by src_ip, uri_domain, uri_path | eventstats sum(count) as total_requests by src_ip, uri_domain | where total_requests > 100
>
># Access to Robots.txt Files
>index=web sourcetype=corelight_http | search uri_path="/robots.txt" | stats count by src_ip, uri_domain
>
># Searches for Subdomains
>index=bro sourcetype=corelight_dns | search query_type="A" OR query_type="CNAME" | stats count by id.orig_h, query | where query LIKE "%.example.com"
>
># Requests to Sensitive URLs
>index=web sourcetype=corelight_http | search uri_path IN ("/admin", "/backup", "/config") | stats count by src_ip, uri_path
>
>```
></details>

><details><summary><strong>T1596.004 - Search Open Technical Databases: CDNs</strong></summary>
>
><br>
>
>>[T1596.004 MITRE Page](https://attack.mitre.org/techniques/T1596/004)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search content delivery network (CDN) data about victims that can be used during targeting. CDNs allow an organization to host content from a distributed, load balanced array of servers. CDNs may also allow organizations to customize content delivery based on the requestor’s geographical region.
>> 
>> Adversaries may search CDN data to gather actionable information. Threat actors can use online resources and lookup tools to harvest information about content servers within a CDN. Adversaries may also seek and target CDN misconfigurations that leak sensitive information not intended to be hosted and/or do not have the same protection mechanisms (ex: login portals) as the content hosted on the organization’s website.(Citation: DigitalShadows CDN) Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [Drive-by Compromise](https://attack.mitre.org/techniques/T1189)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Access to Sensitive Web Resources
>>index=web sourcetype=corelight_http | search uri_path IN ("/admin", "/backup", "/config") | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1596.001 - Search Open Technical Databases: DNS/Passive DNS</strong></summary>
>
><br>
>
>>[T1596.001 MITRE Page](https://attack.mitre.org/techniques/T1596/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search DNS data for information about victims that can be used during targeting. DNS information may include a variety of details, including registered name servers as well as records that outline addressing for a target’s subdomains, mail servers, and other hosts.
>> 
>> Adversaries may search DNS data to gather actionable information. Threat actors can query nameservers for a target organization directly, or search through centralized repositories of logged DNS query responses (known as passive DNS).(Citation: DNS Dumpster)(Citation: Circl Passive DNS) Adversaries may also seek and target DNS misconfigurations/leaks that reveal information about internal networks. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Automated Subdomain Discovery
>>index=bro sourcetype=corelight_dns | stats count by id.orig_h, query | where query LIKE "%.example.com" AND count > 50
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1596.003 - Search Open Technical Databases: Digital Certificates</strong></summary>
>
><br>
>
>>[T1596.003 MITRE Page](https://attack.mitre.org/techniques/T1596/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search public digital certificate data for information about victims that can be used during targeting. Digital certificates are issued by a certificate authority (CA) in order to cryptographically verify the origin of signed content. These certificates, such as those used for encrypted web traffic (HTTPS SSL/TLS communications), contain information about the registered organization such as name and location.
>> 
>> Adversaries may search digital certificate data to gather actionable information. Threat actors can use online resources and lookup tools to harvest information about certificates.(Citation: SSLShopper Lookup) Digital certificate data may also be available from artifacts signed by the organization (ex: certificates used from encrypted web traffic are served with content).(Citation: Medium SSL Cert) Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Website Mirroring
>>index=web sourcetype=corelight_http | search user_agent IN ("Wget/*", "HTTrack/*") | stats count by src_ip, user_agent
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1596.005 - Search Open Technical Databases: Scan Databases</strong></summary>
>
><br>
>
>>[T1596.005 MITRE Page](https://attack.mitre.org/techniques/T1596/005)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search within public scan databases for information about victims that can be used during targeting. Various online services continuously publish the results of Internet scans/surveys, often harvesting information such as active IP addresses, hostnames, open ports, certificates, and even server banners.(Citation: Shodan)
>> 
>> Adversaries may search scan databases to gather actionable information. Threat actors can use online resources and lookup tools to harvest information from these services. Adversaries may seek information about their already identified targets, or use these datasets to discover opportunities for successful breaches. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593)), establishing operational resources (ex: [Develop Capabilities](https://attack.mitre.org/techniques/T1587) or [Obtain Capabilities](https://attack.mitre.org/techniques/T1588)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>>```
>></details>
></details>
>
><details><summary><strong>T1596.002 - Search Open Technical Databases: WHOIS</strong></summary>
>
><br>
>
>>[T1596.002 MITRE Page](https://attack.mitre.org/techniques/T1596/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search public WHOIS data for information about victims that can be used during targeting. WHOIS data is stored by regional Internet registries (RIR) responsible for allocating and assigning Internet resources such as domain names. Anyone can query WHOIS servers for information about a registered domain, such as assigned IP blocks, contact information, and DNS nameservers.(Citation: WHOIS)
>> 
>> Adversaries may search WHOIS data to gather actionable information. Threat actors can use online resources or command-line utilities to pillage through WHOIS data for information about potential victims. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Active Scanning](https://attack.mitre.org/techniques/T1595) or [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Acquire Infrastructure](https://attack.mitre.org/techniques/T1583) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Trusted Relationship](https://attack.mitre.org/techniques/T1199)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Search Engine Discovery
>>index=web sourcetype=web_proxy | search uri_domain IN ("google.com", "bing.com", "duckduckgo.com") AND uri_query="example.com" | stats count by src_ip, uri_domain
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1593 - Search Open Websites/Domains</summary>

>[T1593 MITRE Page](https://attack.mitre.org/techniques/T1593)
>
><details><summary>Description</summary>
>
> Adversaries may search freely available websites and/or domains for information about victims that can be used during targeting. Information about victims may be available in various online sites, such as social media, new sites, or those hosting information about business operations such as hiring or requested/rewarded contracts.(Citation: Cyware Social Media)(Citation: SecurityTrails Google Hacking)(Citation: ExploitDB GoogleHacking)
> 
> Adversaries may search in different online sites depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [External Remote Services](https://attack.mitre.org/techniques/T1133) or [Phishing](https://attack.mitre.org/techniques/T1566)).
></details>
>
><details><summary>Detection</summary>
>
> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
> 
> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
></details>
>
><details><summary>Data Sources</summary>
>
>- None></details>
>
><details><summary>SPL</summary>
>
>```spl
># Queries for Public Metadata
>index=web sourcetype=web_proxy | search uri_domain IN ("metadata.google.internal", "169.254.169.254") | stats count by src_ip, uri_domain
>
># Access to Public Code or Data Repositories
>index=web sourcetype=web_proxy | search uri_domain IN ("github.com", "gitlab.com", "bitbucket.org") | stats count by src_ip, uri_domain
>
># Download of Public Configuration Files
>index=web sourcetype=corelight_http | search uri_path IN (*.yml, *.json, *.conf) | stats count by src_ip, uri_path
>
># Searches for API Keys or Credentials
>index=web sourcetype=web_proxy | search uri_query IN ("api_key", "token", "secret") | stats count by src_ip, uri_query
>
>```
></details>

><details><summary><strong>T1593.003 - Search Open Websites/Domains: Code Repositories</strong></summary>
>
><br>
>
>>[T1593.003 MITRE Page](https://attack.mitre.org/techniques/T1593/003)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search public code repositories for information about victims that can be used during targeting. Victims may store code in repositories on various third-party websites such as GitHub, GitLab, SourceForge, and BitBucket. Users typically interact with code repositories through a web application or command-line utilities such as git.  
>> 
>> Adversaries may search various public code repositories for various information about a victim. Public code repositories can often be a source of various general information about victims, such as commonly used programming languages and libraries as well as the names of employees. Adversaries may also identify more sensitive data, including accidentally leaked credentials or API keys.(Citation: GitHub Cloud Service Credentials) Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598)), establishing operational resources (ex: [Compromise Accounts](https://attack.mitre.org/techniques/T1586) or [Compromise Infrastructure](https://attack.mitre.org/techniques/T1584)), and/or initial access (ex: [Valid Accounts](https://attack.mitre.org/techniques/T1078) or [Phishing](https://attack.mitre.org/techniques/T1566)). 
>> 
>> **Note:** This is distinct from [Code Repositories](https://attack.mitre.org/techniques/T1213/003), which focuses on [Collection](https://attack.mitre.org/tactics/TA0009) from private and internally hosted code repositories. 
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. 
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Download of Public DevOps Files
>>index=web sourcetype=corelight_http | search uri_path IN (*.yml, *.json, *.conf, *.sh) | stats count by src_ip, uri_path
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1593.002 - Search Open Websites/Domains: Search Engines</strong></summary>
>
><br>
>
>>[T1593.002 MITRE Page](https://attack.mitre.org/techniques/T1593/002)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may use search engines to collect information about victims that can be used during targeting. Search engine services typical crawl online sites to index context and may provide users with specialized syntax to search for specific keywords or specific types of content (i.e. filetypes).(Citation: SecurityTrails Google Hacking)(Citation: ExploitDB GoogleHacking)
>> 
>> Adversaries may craft various search engine queries depending on what information they seek to gather. Threat actors may use search engines to harvest general information about victims, as well as use specialized queries to look for spillages/leaks of sensitive information such as network details or credentials. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Valid Accounts](https://attack.mitre.org/techniques/T1078) or [Phishing](https://attack.mitre.org/techniques/T1566)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Search Code Repositories for Secrets
>>index=web sourcetype=web_proxy | search uri_domain IN ("github.com", "gitlab.com") AND uri_query IN ("password", "secret", "token") | stats count by src_ip, uri_query
>>
>>```
>></details>
></details>
>
><details><summary><strong>T1593.001 - Search Open Websites/Domains: Social Media</strong></summary>
>
><br>
>
>>[T1593.001 MITRE Page](https://attack.mitre.org/techniques/T1593/001)
>>
>><details><summary>Description</summary>
>>
>> Adversaries may search social media for information about victims that can be used during targeting. Social media sites may contain various information about a victim organization, such as business announcements as well as information about the roles, locations, and interests of staff.
>> 
>> Adversaries may search in different social media sites depending on what information they seek to gather. Threat actors may passively harvest data from these sites, as well as use information gathered to create fake profiles/groups to elicit victim’s into revealing specific information (i.e. [Spearphishing Service](https://attack.mitre.org/techniques/T1598/001)).(Citation: Cyware Social Media) Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Spearphishing via Service](https://attack.mitre.org/techniques/T1566/003)).
>></details>
>>
>><details><summary>Detection</summary>
>>
>> Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
>> 
>> Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
>></details>
>>
>><details><summary>Data Sources</summary>
>>
>>- None>></details>
>>
>><details><summary>SPL</summary>
>>
>>```spl
>># Cloud Metadata API Access
>>index=web sourcetype=web_proxy | search uri_domain IN ("169.254.169.254", "metadata.google.internal") | stats count by src_ip, uri_domain
>>
>>```
>></details>
></details>
>
---

</details>

<details><summary>T1594 - Search Victim-Owned Websites</summary>

>[T1594 MITRE Page](https://attack.mitre.org/techniques/T1594)
>
><details><summary>Description</summary>
>
> Adversaries may search websites owned by the victim for information that can be used during targeting. Victim-owned websites may contain a variety of details, including names of departments/divisions, physical locations, and data about key employees such as names, roles, and contact info (ex: [Email Addresses](https://attack.mitre.org/techniques/T1589/002)). These sites may also have details highlighting business operations and relationships.(Citation: Comparitech Leak)
> 
> Adversaries may search victim-owned websites to gather actionable information. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: [Phishing for Information](https://attack.mitre.org/techniques/T1598) or [Search Open Technical Databases](https://attack.mitre.org/techniques/T1596)), establishing operational resources (ex: [Establish Accounts](https://attack.mitre.org/techniques/T1585) or [Compromise Accounts](https://attack.mitre.org/techniques/T1586)), and/or initial access (ex: [Trusted Relationship](https://attack.mitre.org/techniques/T1199) or [Phishing](https://attack.mitre.org/techniques/T1566)).
> 
> In addition to manually browsing the website, adversaries may attempt to identify hidden directories or files that could contain additional sensitive information or vulnerable functionality. They may do this through automated activities such as [Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003), as well as by leveraging files such as sitemap.xml and robots.txt.(Citation: Perez Sitemap XML 2023)(Citation: Register Robots TXT 2015) 
></details>
>
><details><summary>Detection</summary>
>
> Monitor for suspicious network traffic that could be indicative of adversary reconnaissance, such as rapid successions of requests indicative of web crawling and/or large quantities of requests originating from a single source (especially if the source is known to be associated with an adversary). Analyzing web metadata may also reveal artifacts that can be attributed to potentially malicious activity, such as referer or user-agent string HTTP/S fields.
></details>
>
><details><summary>Data Sources</summary>
>
>- Application Log: Application Log Content
></details>
>
><details><summary>SPL</summary>
>
>```spl
># Automated Website Crawling
>index=web sourcetype=corelight_http OR sourcetype=web_proxy | stats count by src_ip, uri_domain, uri_path | eventstats sum(count) as total_requests by src_ip, uri_domain | where total_requests > 100
>
># Access to Robots.txt Files
>index=web sourcetype=corelight_http | search uri_path="/robots.txt" | stats count by src_ip, uri_domain
>
># Search for Subdomains
>index=bro sourcetype=corelight_dns | search query_type="A" OR query_type="CNAME" | stats count by id.orig_h, query | where query LIKE "%.example.com"
>
># Requests to Sensitive URLs
>index=web sourcetype=corelight_http | search uri_path IN ("/admin", "/backup", "/config") | stats count by src_ip, uri_path
>
>```
></details>