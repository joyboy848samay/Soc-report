GDPR - Personal Data Transferred to Third Countries/Regions

Offense Information

Offense ID :

Offense Description :

Magnitude :

Source IP :

Destination IP :

Username :

IOC

External destination IP : 60.209.29.106

Note : The destination IP has no malicious detections on VirusTotal. It is identified as an investigation indicator rather than a confirmed malicious IOC.

Initial Analysis

It was observed that a Check Point firewall detected SSL tunneling on an outbound TCP connection from the internal IP address 172.16.0.21 to the external IP address 60.209.29.106 on destination port 8444.

The connection was associated with the username sampleuser (user1). The event payload also contains the user's email address, user1@experiencecenter.qradar.ibm.test.

The firewall action was monitor, which indicates that the activity was detected and monitored without any indication of the connection being blocked.

After checking the destination IP address on VirusTotal, no malicious detections were found. However, the IP address is associated with a Chinese ISP.

After reviewing the QRadar rules associated with this offense, it was observed that the destination IP falls outside the configured permitted regions and the personal data-related email property is populated in the event.

These conditions resulted in the generation of a GDPR offense for possible personal data transfer to an unauthorized region.

Conclusion

It is a True Positive in terms of the configured QRadar rule conditions because an outbound connection to a destination outside the permitted regions was detected and a personal data-related property was populated.

However, the actual transfer of personal information and violation of GDPR cannot be confirmed from the available firewall event. Further investigation is required.

Deep Observation

From the Check Point firewall event, it was observed that the internal machine 172.16.0.21 established or attempted an outbound TCP connection to the external IP address 60.209.29.106 using destination port 8444.

The firewall detected the activity as SSL tunneling under the application control protection type. The event was recorded under firewall rule 84 and the DMZ security policy.

The firewall action was monitor, and the accounting field was set to 0. There is no information available regarding the amount or content of the data transferred through the connection.

Although SSL tunneling was detected, the application or service responsible for the connection cannot be confirmed. It also cannot be confirmed whether HTTPS was used.

After reviewing the QRadar rule conditions, it was observed that the third-country data transfer rule checks whether communication from a local IP address is made to a destination outside the configured permitted regions.

The personal data transfer rule checks whether personal data-related custom properties, such as EC Email and other configured personal information properties, are populated in the event.

In this event, the email property contains user1@experiencecenter.qradar.ibm.test. The presence of this property and the destination outside the permitted regions resulted in the generation of the GDPR offense.

However, the email address present in the firewall payload could be user identification information rather than the actual data transferred through the connection.

The destination IP address has no malicious detections on VirusTotal. However, the reputation of the destination IP does not determine whether a personal data transfer is authorized under company policy.

Based on the available information, there is a possibility of unauthorized personal data transfer to a third country. However, the actual data transferred, purpose of the connection, user objection status and authorization of the transfer cannot be confirmed from the available event.

Timeline

Event 1 : Outbound SSL Tunneling Detected

Log Source : Check Point Firewall
Firewall Hostname : checkpoint.firewall-1.example.com
Firewall IP : 172.16.0.2
Source IP : 172.16.0.21
Source Port : 31753
Destination IP : 60.209.29.106
Destination Port : 8444
Destination Country : China
Protocol : TCP
Direction : Outbound
Username : sampleuser (user1)
Email : user1@experiencecenter.qradar.ibm.test
Attack Name : SSL Tunneling
Protection Type : app_control
Action : Monitor
Severity : 0
Confidence Level : 2
Firewall Rule : 84
Policy Name : DMZ
Interface : bond1.3001
Has Accounting : 0

Observation :

The firewall detected SSL tunneling on an outbound connection from an internal machine to an external destination. The event also contains the user's email address. The content and amount of data transferred are unknown.

---

Event 2 : GDPR Rule Detection

Log Source : Custom Rules Engine
Rule Name : EC: Personal Data Transferred to Third Countries/Regions
Offense Index : Destination IP
Destination IP : 60.209.29.106
Personal Data Property : EC Email

Observation :

QRadar detected communication to a destination outside the configured permitted regions along with a populated personal data-related property, resulting in the generation of a GDPR offense.

Recommendation

Verify the purpose of the outbound connection with the associated user.

Identify the application responsible for the SSL tunneling activity.

Review the available network and application logs to identify the data transferred.

Verify whether the destination and personal data transfer are authorized under company policy.

Restrict unauthorized connections to destinations outside the permitted regions.

Escalate to the data protection team if unauthorized personal data transfer is confirmed.

Review the QRadar rule conditions to reduce false detections caused by user identification properties.