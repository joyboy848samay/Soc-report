Cryptocurrency Mining Threat

Offense Information

Offense ID :

Offense Description : Detected a Cryptocurrency Mining Activity Based on Threat Name

Source IP : 172.16.0.10

Destination IP : 172.16.123.123

Username : qradar\user1

Magnitude :

Severity :

Credibility :

Relevance :

Start Time :

Event Count :

Offense Status :

IOC

Detected threat name : Trojan.JS.Miner.m

Suspicious file name : file1.ext

Suspicious file path : C:\Program Files\QRadar\file1.ext

Initial Analysis

It was observed that a Virus Found event was recorded by Kaspersky Security Center (172.16.0.1). The event contains the hostname KAGENT and is associated with the username qradar\user1.

The antivirus detected a file named file1.ext located in C:\Program Files\QRadar. The virus name present in the event payload is Trojan.JS.Miner.m, which indicates a possible JavaScript-based cryptocurrency mining Trojan.

However, an inconsistency was observed in the event payload. The detection description identifies the file as EICAR-Test-File, while the virus name property identifies it as Trojan.JS.Miner.m.

EICAR is a harmless test file used to verify whether antivirus software is working properly.

The cryptocurrency mining offense was generated based on the threat name present in the event payload.

There are no further events available to confirm whether the detected file was executed, blocked, deleted or quarantined.

Conclusion

It is considered a suspected True Positive because Kaspersky reported a file with the threat name Trojan.JS.Miner.m, which triggered the cryptocurrency mining rule in QRadar.

However, an inconsistency was observed between the detection description and the virus name, as the description identifies an EICAR test file.

There is a possibility that the user downloaded an EICAR test file from an unverified source containing malicious content.

Due to limited logs, the actual file content, malware execution and cryptocurrency mining activity cannot be confirmed. Further investigation is required.

Deep Observation

From the Kaspersky Security Center event, it was observed that the event identifier is GNRL_EV_VIRUS_FOUND, which indicates that the antivirus detected a virus or other threat.

The endpoint product mentioned in the payload is Kaspersky Endpoint Security (KES), with product version 10.2.2.0 and display version 10.2.2.10459.

The event contains the hostname KAGENT and identifies qradar\user1 as the initiator. The file associated with the detection is file1.ext, located in C:\Program Files\QRadar.

The file has an .ext extension. However, the actual file type and content cannot be determined based on its extension.

An important observation was made in the EVC_EV_DESC and EVC_EV_VIRUS_NAME properties.

The EVC_EV_DESC property contains the detection result EICAR-Test-File, while the EVC_EV_VIRUS_NAME property contains Trojan.JS.Miner.m.

EICAR is a harmless test file used to verify the detection capability of antivirus software. Trojan.JS.Miner.m, on the other hand, indicates a possible JavaScript-based cryptocurrency mining Trojan.

There is a possibility that the user was performing antivirus testing and downloaded an EICAR test file from an unverified source. The downloaded file might have contained malicious content along with EICAR test content.

Another possibility is that the file was a genuine EICAR test file or an actual mining Trojan, but incorrect information was recorded in one of the detection properties.

These scenarios cannot be confirmed without reviewing the original Kaspersky detection, file content and download history.

From the QRadar detection configuration, it was observed that the cryptocurrency mining offense is generated based on the threat name.

The custom property EC Threat Name is used to identify the threat name from the event payload. The associated reference set is EC Cryptocurrency Mining Threat names.

The presence of Trojan.JS.Miner.m in the event appears to have resulted in the cryptocurrency mining rule being triggered.

The Custom Rules Engine generates a new event and associates it with the offense. The offense is indexed by threat name, which allows events containing the same threat name to be grouped into a single offense.

The payload contains three different internal IP addresses: source IP 172.16.0.10, destination IP 172.16.123.123 and identity source IP 172.16.0.11. Further verification is required to identify the actual affected endpoint and the relationship between these IP addresses.

There are no process creation, network communication or other endpoint events available to confirm whether the detected file was executed.

There is also no information regarding communication with cryptocurrency mining pools, increased CPU usage or persistence on the endpoint.

The event indicates that a threat was detected, but there is no information available to confirm whether Kaspersky successfully blocked, deleted or quarantined the file.

Based on the available information, this offense indicates possible cryptocurrency mining malware detection rather than confirmed cryptocurrency mining activity.

Timeline

Event 1 : Possible Cryptocurrency Mining Trojan Detected

Event Name : Virus Found
Event Identifier : GNRL_EV_VIRUS_FOUND
Log Source : Kaspersky Security Center
Log Source IP : 172.16.0.1
Log Format : LEEF 1.0
Vendor : KasperskyLab
Product : SecurityCenter
Device Time : 2014-12-18 08:17:50
Source IP : 172.16.0.10
Destination IP : 172.16.123.123
Identity Source IP : 172.16.0.11
Hostname : KAGENT
NetBIOS Name : KAGENT
Username : qradar\user1
User Role in Detection : Initiator
Endpoint Product : KES
Product Version : 10.2.2.0
Product Display Version : 10.2.2.10459
Detection Description : EICAR-Test-File
Virus Name : Trojan.JS.Miner.m
File Name : file1.ext
File Path : C:\Program Files\QRadar\file1.ext

Observation :

Kaspersky detected a file associated with the username qradar\user1. The detection description identifies an EICAR test file, while the virus name identifies a cryptocurrency mining Trojan. Further investigation is required to verify the actual threat.

---

Event 2 : Cryptocurrency Mining Rule Detection

Log Source : Custom Rules Engine
Event Name : Detected a Cryptocurrency Mining Activity Based on Threat Name
Rule Name : EC: Detected a Cryptocurrency Mining Activity Based on Threat Name
Custom Property : EC Threat Name
Threat Name : Trojan.JS.Miner.m
Reference Set : EC Cryptocurrency Mining Threat names
Offense Index : Threat Name
Rule Response : Dispatch New Event

Observation :

QRadar generated a cryptocurrency mining offense based on the threat name present in the antivirus event. The offense does not independently confirm that cryptocurrency mining was performed on the endpoint.

Recommendation

Verify the original threat detection in Kaspersky Security Center.

Confirm whether the user was performing antivirus testing.

Review the browser download history to identify the source of the detected file.

Collect and analyze the file hash and content in a secure environment.

Verify whether the detected file was blocked, deleted or quarantined.

Perform a full antivirus scan on the affected endpoint.

Review process execution and network logs for cryptocurrency mining activity.

Isolate the affected endpoint if malicious activity is confirmed.

Review the conflicting detection properties to identify any event reporting or property extraction issues.

Escalate the offense to L2 for further investigation.
