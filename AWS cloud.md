IOC

Suspicious email sender : admin.AWS.console.management.aws.amazon.com@yoyobadh.date

Suspicious email sender domain : yoyobadh.date

Suspicious email attachment : critical AWS bill.docx

Phishing email subject : Urgent: AWS bill

Suspicious AWS login source IP : 193.184.16.214

Suspicious AWS login and API call source IP : 89.223.26.52

Initial Analysis

It was observed that an email event was recorded by the email server (192.168.0.15). The email was sent from admin.AWS.console.management.aws.amazon.com@yoyobadh.date to userD@example.com with the subject "Urgent: AWS bill" and an attachment named "critical AWS bill.docx". The sender's email address does not seem to belong to the official AWS domain, which makes the email suspicious.

A process creation event was observed on the IE8WIN7 machine under userD, the same user who received the email. The process image is cmd.exe and its parent process is WINWORD.EXE. It is suspicious because Microsoft Word normally does not need to create a command prompt. It is possible that this process was created by opening the suspicious email attachment. However, there are no further events available to understand what commands were executed or what activity was performed using cmd.exe.

There are two console login events recorded by AWS CloudTrail from two different external IP addresses, 193.184.16.214 and 89.223.26.52. Both console logins were successful at the same time using the username userD on signin.amazonaws.com. It was also observed that both logins were performed without MFA.

Another important event was RunInstances from ec2.amazonaws.com. The request was made from the same external IP address 89.223.26.52 using userD's account through AWS CLI on Kali Linux. The request was made to create a virtual instance of type t2.micro using an AMI image and an AWS access key. The response shows that an EC2 instance was created. Multiple RunInstances events were observed, but all contain the same instance ID. This activity could be an attempt to misuse AWS resources or distract the security team, but the purpose of creating the instance is not confirmed.

A ListBuckets event was also observed from s3.amazonaws.com. S3 is an AWS storage service where files and other data are stored inside buckets. The request was made by userD from the same external IP address 89.223.26.52 using AWS CLI on Kali Linux. The ListBuckets request is used to get a list of available S3 buckets in the AWS account. It seems that someone was trying to find available storage buckets. The response elements are null, so the list of buckets returned is not visible in the log.

Another event named GetObject was observed from s3.amazonaws.com. The request was made by userD from the same external IP address using the same AWS access key observed in the RunInstances event. The request was made to access a file named fullDB_dump30102018.dump from the bucket db_backups2032. From the file name, it seems to be a database backup file. This activity is suspicious as someone might be trying to access or download sensitive data from the AWS account. There is no response information available in the event to confirm whether the file was successfully downloaded.

Conclusion

It is a True Positive because a suspicious email was received by userD, and Microsoft Word was observed creating a cmd.exe process. Successful AWS console logins from two external IP addresses without MFA were also observed, along with suspicious EC2 instance creation and an attempt to access a database backup file. These activities indicate possible compromise and misuse of the AWS account, along with possible data exfiltration.

Deep Observation

From the email event, it was observed that the sender was trying to impersonate AWS by using AWS-related words in the email address, but the actual sender domain is yoyobadh.date, which does not belong to AWS. The subject "Urgent: AWS bill" could be used to create urgency and make the user open the attached DOCX file.

From the Sysmon process creation event, it was observed that WINWORD.EXE created a cmd.exe process on the IE8WIN7 machine under userD. The process was running with Medium integrity level. It is possible that the user opened the suspicious attachment, which resulted in the execution of cmd.exe. However, there are no further process or network events available to confirm what happened after the process creation or whether AWS credentials were stolen.

From AWS CloudTrail, two successful console logins were observed from 193.184.16.214 (Finland) and 89.223.26.52 (Russia). Both logins were performed using userD without MFA. After checking both IP addresses on VirusTotal, no malicious history or malicious flags were found. However, based on the suspicious activities observed in this offense, these IP addresses are considered suspicious regardless of their reputation.

It was also observed that the username in the console login payload is userD, but the IAM ARN contains user22. There is an inconsistency between the username and the IAM ARN. Further verification of the IAM user and account details is required to confirm which user was involved in the console login.

From the RunInstances event, it was observed that the request was made from 89.223.26.52 using AWS CLI on Kali Linux. The request contains the access key ID ASIA5IO5NAC2OIBXQ4NY, which indicates the use of temporary AWS credentials. The request was made to create a t2.micro EC2 instance using the AMI ami-0b59bfac6be064b78 in the us-east-2 region. The response contains the instance ID i-0585381ce2cab9732, which indicates that an instance was created.

Multiple RunInstances events were observed, but all contain the same instance ID, so it cannot be confirmed that multiple instances were created. The purpose of creating the EC2 instance could be misuse of AWS resources or an attempt to distract the security team. However, the actual purpose is not confirmed.

From the ListBuckets event, it was observed that the same external IP address 89.223.26.52 and username userD were used to request a list of S3 buckets through AWS CLI on Kali Linux. It seems that the attacker was trying to discover available storage resources in the AWS account to find sensitive data. The response elements are null, so the list of buckets returned is not available in the event.

From the GetObject event, it was observed that the same external IP address and access key ID used in the RunInstances event were used to request the file fullDB_dump30102018.dump from the S3 bucket db_backups2032. The request contains AWS signature-related parameters, including an expiry value of 300 seconds. These parameters suggest the use of a presigned URL to access the file.

It was also observed that the bucket name in the request parameters is db_backups2032, but the object ARN contains mystorage2007. Further verification is required to identify the actual S3 bucket from which the file was requested.

From the file name, it seems to be a database backup file. The attacker might be trying to download sensitive data from the AWS account, which indicates possible data exfiltration. However, successful downloading of the file cannot be confirmed from the available logs.

Based on the overall observation, the possible attack scenario is that the attacker sent a phishing email to userD by impersonating AWS. Opening the suspicious attachment might have resulted in command execution and possible compromise of AWS credentials. The attacker might have used these credentials to successfully log in to the AWS console, create an EC2 instance, discover available S3 buckets and access a database backup file for possible data exfiltration.

There are inconsistencies in the timestamps inside the event payloads, due to which the exact sequence of events cannot be confirmed. Also, due to limited logs, the method of credential compromise, the purpose of EC2 instance creation and successful data exfiltration cannot be confirmed. Further investigation is required.

Timeline

Event 1 : Suspicious Email Received

Sender : admin.AWS.console.management.aws.amazon.com@yoyobadh.date
Recipient : userD@example.com
Subject : Urgent: AWS bill
Attachment : critical AWS bill.docx
Email Server IP : 192.168.0.15

Observation :
The attacker might have sent a phishing email by impersonating AWS to make the user open the suspicious attachment.

---

Event 2 : Suspicious Process Creation

Log Source : Windows Sysmon
Event ID : 1
Computer : IE8WIN7
Username : domain\userD
Process Image : C:\Windows\System32\cmd.exe
Parent Process : WINWORD.EXE
Command Line : C:\Windows\System32\cmd.exe
Current Directory : C:\Users\userD
Integrity Level : Medium

Observation :
Microsoft Word created a cmd.exe process under the same user who received the suspicious email. This could be the result of opening the suspicious attachment. Further activity performed using cmd.exe is unknown.

---

Event 3 : Successful AWS Console Login

Event Name : ConsoleLogin
Event Source : signin.amazonaws.com
Username : userD
Identity Type : IAMUser
Account ID : 911534260404
IAM ARN : arn:aws:iam::911534260404:user/user22
Source IP : 193.184.16.214
Source Location : Finland
AWS Region : us-east-2
Login Status : Success
MFA Used : No

Observation :
A successful AWS console login was observed from an external IP address without MFA. It is possible that the attacker gained access to the AWS account using compromised credentials.

---

Event 4 : Successful AWS Console Login From Another IP

Event Name : ConsoleLogin
Event Source : signin.amazonaws.com
Username : userD
Identity Type : IAMUser
Account ID : 911534260404
IAM ARN : arn:aws:iam::911534260404:user/user22
Source IP : 89.223.26.52
Source Location : Russia
AWS Region : us-east-2
Login Status : Success
MFA Used : No

Observation :
Another successful console login was observed from a different external IP address using the same username without MFA. This IP address was also observed in further AWS activities.

---

Event 5 : EC2 Instance Creation

Event Name : RunInstances
Event Source : ec2.amazonaws.com
Username : userD
Source IP : 89.223.26.52
Account ID : 911534260404
Access Key ID : ASIA5IO5NAC2OIBXQ4NY
User Agent : AWS CLI on Kali Linux
AWS Region : us-east-2
AMI ID : ami-0b59bfac6be064b78
Instance Type : t2.micro
Key Name : key
Instance ID : i-0585381ce2cab9732
Private DNS : ip-172-31-32-150.us-east-2.compute.internal

Observation :
The attacker might have used temporary AWS credentials to create an EC2 instance through AWS CLI. Multiple RunInstances events were observed with the same instance ID. The purpose of creating the instance is unknown.

---

Event 6 : S3 Bucket Discovery

Event Name : ListBuckets
Event Source : s3.amazonaws.com
Username : userD
Source IP : 89.223.26.52
Account ID : 911534260404
User Agent : AWS CLI on Kali Linux
AWS Region : us-east-1
Request Parameters : null
Response Elements : null

Observation :
A request was made to get a list of available S3 buckets in the AWS account. The attacker might have been trying to discover storage resources containing sensitive data.

---

Event 7 : Possible Data Exfiltration

Event Name : GetObject
Event Source : s3.amazonaws.com
Username : userD
Source IP : 89.223.26.52
Account ID : 911534260404
Access Key ID : ASIA5IO5NAC2OIBXQ4NY
User Agent : AWS CLI on Kali Linux
AWS Region : us-west-2
Bucket Name : db_backups2032
Object Name : fullDB_dump30102018.dump
Object ARN : arn:aws:s3:::mystorage2007/fullDB_dump30102018.dump
Signature Algorithm : AWS4-HMAC-SHA256
Signed Request Expiry : 300 seconds

Observation :
The attacker might have used the same temporary AWS credentials to access a database backup file from S3 for possible data exfiltration. The successful download of the file cannot be confirmed from the available logs.

---

Note : The above timeline is based on the possible attack sequence and correlation between events rather than the timestamps inside the payloads, as inconsistencies were observed in the event timestamps.

Recommendation
Block the suspicious sender email address and domain on the email security gateway.
Block the suspicious source IP addresses after verifying legitimate business usage.
Isolate the IE8WIN7 machine and perform a malware scan.
Remove the suspicious email and attachment from affected mailboxes.
Reset the compromised user's password and revoke active AWS sessions and affected credentials.
Enable MFA for all IAM users.
Verify the suspicious EC2 instance and terminate it if unauthorized.
Review IAM permissions and provide only the required access to AWS resources.
Review S3 access logs to identify any unauthorized access or data downloads.
Add the identified IOCs to the SIEM reference set for future detection.
Provide phishing awareness training to employees.
