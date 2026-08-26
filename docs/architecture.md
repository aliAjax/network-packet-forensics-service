# Architecture

```mermaid
flowchart LR
  Client --> HTTP
  HTTP --> CaseApp
  CaseApp --> PCAP[PCAP Codec]
  CaseApp --> Reassembly
  CaseApp --> Protocol
  CaseApp --> Repo[(Repository Port)]
  CaseApp --> Evidence[Hash Chain Evidence]
```

状态：`opened -> collecting -> triaged -> sealed -> exported -> expired`。封存只允许证据链校验成功，并将 root hash 写入案件版本。
