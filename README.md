In this lab, I used Snort IDS on my Kali Linux machine to detect multiple types of malicious or suspicious network activity that I intentionally launched against my Windows 10 virtual machine. This included SYN, FIN, and NULL scans, ICMP echo requests, SSH brute force attempts, and ICMP Flood/DDoS testing. The goal was to understand how Snort rules work, how detection filters behave, and how attackers generate different network patterns during reconnaissance and attacks. All traffic was generated from my Linux attacker VM and sent to my Windows 10 target VM inside a host-only virtualized network.

I created custom Snort rules inside /etc/snort/local.rules to detect different types of Nmap scans, ICMP activity, and brute force behavior. Here are the exact rules used in this project:

alert icmp any any -> any any (msg:"ICMP Echo Request"; itype:8; sid:1; rev:2;)
alert tcp any any -> any any (flags:S; msg:"Nmap SYN Scan Detected"; sid:10002; rev:2;)
alert tcp any any -> any any (flags:0; msg:"Nmap NULL Scan Detected"; sid:10003; rev:1;)
alert tcp any any -> any any (flags:F; msg:"Nmap FIN Scan Detected"; sid:10004; rev:1;)
alert tcp any any -> any 22 (msg:"Brute Force Detected"; detection_filter:track by_src, count 5, seconds 10; sid:20000; rev:1;)
alert icmp any any -> any any (msg:"ICMP Flood/DDoS"; detection_filter:track by_src, count 50, seconds 3; sid:5002; rev:1;)
<img width="1537" height="864" alt="Rules" src="https://github.com/user-attachments/assets/de4f3bd8-2a4c-4135-9c17-248235ca7ef4" />


To test these rules, I executed several attack simulations directly from my Linux VM against my Windows 10 VM. A FIN scan using nmap -sF <ip> triggered multiple “Nmap FIN Scan Detected” alerts. A NULL sca using nmap -sN <ip> produced “Nmap NULL Scan Detected,” since NULL scans use no TCP flags. A SYN scan using nmap -sS <ip> generated “Nmap SYN Scan Detected,” capturing the stealth handshake attempts. Basic ICMP ping traffic triggered the ICMP Echo Request rule. For brute force detection, I sent repeated packets to port 22, and once 5 attempts occurred within 10 seconds, Snort triggered the brute force alert. Finally, I performed an ICMP flood using sudo ping -f <ip>, which overwhelmed the target and caused Snort to trigger “ICMP Flood/DDoS” alerts due to exceeding 50 packets within 3 seconds.
<img width="2116" height="882" alt="DDos" src="https://github.com/user-attachments/assets/11da0a7b-59aa-44d7-bb3d-9fe3002a8fae" />
<img width="2273" height="1295" alt="fin scan" src="https://github.com/user-attachments/assets/eb56cc1c-f440-43aa-9d53-0c91fed301bf" />
<img width="2129" height="868" alt="null scan" src="https://github.com/user-attachments/assets/977d9e3e-99f2-4974-8549-b1a37f8dbeb1" />
<img width="2027" height="869" alt="Screenshot 2025-12-10 210233" src="https://github.com/user-attachments/assets/3bcf10e4-cb03-4eb5-8114-373c4cb4e053" />

To run Snort in IDS mode, I used:

sudo snort -A console -q -c /etc/snort/snort.conf -i eth0

Commands used during testing included:

nmap -sS <ip>
nmap -sF <ip>
nmap -sN <ip>
ping <ip>
sudo ping -f <ip>

Throughout the entire test, Snort correctly detected every scan type and malicious traffic pattern coming from my Linux machine to my Windows 10 VM. This lab demonstrates how intrusion detection works at the packet level and how custom rules allow security teams to monitor threat activity such as reconnaissance, brute force attempts, and denial-of-service attacks. These concepts directly apply to real-world SOC, Blue Team, and System Engineer (Firewall/Proxy) responsibilities.
