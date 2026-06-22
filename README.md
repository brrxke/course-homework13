# course-homework13

### Rules

---

```
# 1
alert tcp any any -> any any (msg:"TCP FIN packet detected"; flags:F; sid:1000001; rev:1;)
# 2
alert tcp any any -> any any (msg:"TCP RST packet detected"; flags:R; sid:1000002; rev:1;)
# 3
alert tcp any any -> any any (msg:"TCP Xmas Scan detected"; flags:FPU; sid:1000003; rev:1;)
# 4
alert tcp any any -> any any (msg:"TCP NULL Scan detected"; flags:0; sid:1000004; rev:1;)
# 5
alert tcp any any -> any any (msg:"TCP SYN+FIN anomaly detected"; flags:SF; sid:1000005; rev:1;)
# 6
alert tcp any any -> any any (msg:"TCP traffic to server"; flow:to_server,established; sid:1000006; rev:1;)
# 7
alert tcp any any -> any any (msg:"TCP established connection"; flow:established; sid:1000007; rev:1;)
# 8
alert tcp any any -> any 21 (msg:"FTP connection attempt"; flow:to_server; flags:S; sid:1000008; rev:2;)
# 9
alert tcp any any -> any 23 (msg:"Telnet connection attempt"; flow:to_server; flags:S; sid:1000009; rev:2;)
# 10
alert tcp any any -> any 445 (msg:"SMB connection attempt"; flow:to_server; flags:S; sid:1000010; rev:2;)
# 11
alert tcp any any -> any 3389 (msg:"RDP connection attempt"; flow:to_server; flags:S; sid:1000011; rev:2;)
# 12
alert icmp any any -> any any (msg:"ICMP Echo Request detected"; itype:8; icode:0; sid:1000012; rev:1;)
# 13
alert icmp any any -> any any (msg:"ICMP Destination Unreachable Host"; itype:3; icode:1; sid:1000013; rev:1;)
# 14
alert ip any any -> any any (msg:"Large packet over 500 bytes"; dsize:>500; sid:1000014; rev:1;)
# 15
alert http any any -> any any (msg:"HTTP HEAD request detected"; flow:to_server,established; http.method; content:"HEAD"; sid:1000015; rev:1;)
# 16
alert http any any -> any any (msg:"HTTP OPTIONS request detected"; flow:to_server,established; http.method; content:"OPTIONS"; sid:1000016; rev:1;)
# 17
alert http any any -> any any (msg:"HTTP TRACE request detected"; flow:to_server,established; http.method; content:"TRACE"; sid:1000017; rev:1;)
# 18
alert http any any -> any any (msg:"HTTP request to /admin"; flow:to_server,established; http.uri; content:"/admin"; sid:1000018; rev:1;)
# 19
alert http any any -> any any (msg:"HTTP request for .zip file"; flow:to_server,established; http.uri; content:".zip"; endswith; sid:1000019; rev:1;)
# 20
alert http any any -> any any (msg:"HTTP request for .tar.gz file"; flow:to_server,established; http.uri; content:".tar.gz"; endswith; sid:1000020; rev:1;)
# 21
alert http any any -> any any (msg:"HTTP wget User-Agent detected"; flow:to_server,established; http.user_agent; content:"wget"; nocase; sid:1000021; rev:1;)
# 22
alert dns any any -> any any (msg:"DNS query to test.local"; dns.query; content:"test.local"; endswith; sid:1000022; rev:1;)
# 23
alert dns any any -> any any (msg:"DNS query to .xyz TLD"; dns.query; content:".xyz"; endswith; sid:1000023; rev:1;)
# 24
alert http any any -> any any (msg:"Keyword password in HTTP body"; flow:to_server,established; http.request_body; content:"password"; sid:1000024; rev:1;)
# 25
alert http any any -> any any (msg:"Keyword password (nocase) in HTTP body"; flow:to_server,established; http.request_body; content:"password"; nocase; sid:1000025; rev:1;)
# 26
alert tcp any any -> any 80 (msg:"HTTP GET in first 4 bytes (depth)"; flow:to_server,established; content:"GET "; depth:4; sid:1000026; rev:1;)
# 27
alert tcp any any -> any 80 (msg:"String admin at offset 5"; flow:to_server,established; content:"admin"; offset:5; sid:1000027; rev:1;)
# 28
alert http any any -> any any (msg:"user and pass in close proximity"; flow:to_server,established; http.request_body; content:"user"; content:"pass"; distance:0; within:20; sid:1000028; rev:1;)
# 29
alert http any any -> any any (msg:"URI with numeric ID 5+ digits"; flow:to_server,established; http.uri; pcre:"/\/\d{5,}/"; sid:1000029; rev:1;)
# 30
alert http any any -> any any (msg:"HTTP flood threshold 1 per 10s"; flow:to_server; threshold:type limit, track by_src, count 1, seconds 10; sid:1000030; rev:1;)
# 31
alert http any any -> any any (msg:"Access to /login - flowbit set"; flow:to_server,established; http.uri; content:"/login"; flowbits:set,user.visited_login; flowbits:noalert; sid:1000031; rev:1;)
# 32
alert http any any -> any any (msg:"POST detected after /login visit"; flow:to_server,established; flowbits:isset,user.visited_login; http.method; content:"POST"; sid:1000032; rev:1;)
# 33
alert http any any -> any any (msg:"[Stage 1] Recon - access to /robots.txt"; flow:to_server,established; http.uri; content:"/robots.txt"; flowbits:set,attack.stage1; flowbits:noalert; sid:1000033; rev:1;)
alert http any any -> any any (msg:"[Stage 2] Login attempt after recon"; flow:to_server,established; flowbits:isset,attack.stage1; http.uri; content:"/login"; flowbits:set,attack.stage2; flowbits:noalert; sid:1000034; rev:1;)
alert http any any -> any any (msg:"[Stage 3] ATTACK: /admin after login"; flow:to_server,established; flowbits:isset,attack.stage2; http.uri; content:"/admin"; sid:1000035; rev:1;)
```

