# ☁️ GCP-Hound - Google Cloud Security Attack Path Discovery Tool

<div align="center">

**🚀 Advanced GCP Attack Surface Analysis & Privilege Escalation Discovery**

<img width="238" height="197" alt="image" src="https://github.com/user-attachments/assets/cad67dc4-de8d-4c9e-abcf-af2742d0224d" />


[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![BloodHound Compatible](https://img.shields.io/badge/BloodHound-9.9+-red.svg)](https://bloodhound.specterops.io/)

*Visualize complex GCP attack paths with the power of BloodHound*

</div>

---

## Credits

GCP-Hound's BloodHound-compatible graph export feature relies on the excellent [bhopengraph](https://github.com/p0dalirius/bhopengraph/tree/main) library by [@p0dalirius](https://github.com/p0dalirius).

Many thanks to the author for providing an easy, schema-flexible way to generate and export complex attack graphs!

## 🎯 Overview

**GCP-Hound** is an open-source security enumeration and privilege escalation discovery tool designed specifically for Google Cloud Platform environments. Built to integrate seamlessly with **BloodHound's OpenGraph** framework, it transforms complex GCP IAM relationships into interactive attack graphs.

### Project Background

This project began as a personal learning journey into GCP-focused penetration testing and red teaming techniques. While GCP-Hound already provides substantial reconnaissance and analysis capabilities, it remains a work-in-progress tool that will continue evolving with new features and improvements over time.

The tool may currently lack many advanced features, but I'm committed to gradually improving and expanding its capabilities based on community feedback and real-world testing scenarios.

## Limitations

- **API Coverage**: GCP-Hound relies on Google Cloud APIs for enumeration. Some APIs or services may be disabled in target projects by default, resulting in partial data collection. Enabling additional APIs (e.g., via the gcloud CLI) may improve coverage, but this tool is strictly read-only and does not modify cloud configurations.
- - **User and Group Enumeration**: Unlike Azure Entra ID (AAD) or on-premises Active Directory, GCP does not reliably expose APIs to enumerate all users or groups within an organization or project by default. Enumeration of users and groups is only possible if the executing account has sufficient permissions (such as admin privileges or delegated directory roles). Otherwise, group/user visibility is limited or unavailable.
- **Environment Scope**: The tool has primarily been tested in lab and CTF settings. Results in large-scale or production GCP organizations may be incomplete or contain gaps.
- **Edge/Description Accuracy**: Some edge relationship descriptions are generated heuristically and may be imprecise in certain contexts due to the diversity of real-world GCP configurations.

## Known Issues

- Some edge types/descriptions are still experimental and may change.
- Parsing of large GCP environments can result in missed entities if project-level APIs are disabled or throttled.

---

##  Key Features

### **Current Capabilities (Implemented)**
* 🔍 **Comprehensive GCP Enumeration** – Projects, service accounts, storage buckets, BigQuery datasets, logging resources
* 👥 **Identity & Access Analysis** – Users, groups, Google Workspace integration
* 🚨 **Advanced Privilege Escalation Detection** – Service account key analysis, impersonation chains, and log access paths
* ☸️ **Container Security** – GKE cluster enumeration and Kubernetes RBAC analysis
* 🔐 **Secret Management** – Secret Manager enumeration and access analysis
* 💻 **Compute Infrastructure** – VM instances, disks, and compute resource discovery
* 🌐 **Network Mapping** – VPC, subnets, firewall rules, and network topology
* 🏢 **Organizational Structure** – Folder hierarchy and project organization mapping
* 📚 **Logging Resource Discovery** – Log sinks, log buckets, and log metrics with attack edge modeling
* 🎨 **Professional BloodHound Integration** – Structured OpenGraph and saved queries

### **Future Enhancements (Planned)**
- [ ] **Pub/Sub Enumeration** - Topics, subscriptions, and messaging analysis
- [ ] **Cloud Functions Deep Analysis** - Serverless function security assessment

### 🚨 **Advanced Privilege Escalation Detection**
- Service Account Key Analysis – Detect dangerous key creation/management permissions
- Impersonation Chain Discovery – Map cross-account privilege escalation paths
- Log Privilege Analysis – Detect paths allowing unintended or CRITICAL access to logging resources (sinks, buckets, metrics, log streams)
- Risk-Based Scoring – CRITICAL, HIGH, MEDIUM risk classifications (currently not 100% accurate)
- Multi-Hop Attack Chains – Complex privilege escalation and log access paths

### 🎨 **Professional BloodHound Integration**
- **OpenGraph Compatibility** - Structured OpenGraph support with BloodHound 9.9 or later
- **Interactive Visualizations** - Explore attack paths through BloodHound's interface

## Installation & Setup

### **Prerequisites**
- Python 3.9 or higher
- Access to target GCP environment(s)
- BloodHound 9.9 or later to install the extension bundle

### **1. Clone Repository**

## Clone repository

```
git clone https://github.com/F41zK4r1m/GCP-Hound.git
cd GCP-Hound
```

## Create and activate virtual environment

```
python3 -m venv .venv
source .venv/bin/activate # On Windows: .venv\Scripts\activate
```

## Install dependencies

```
pip install -r requirements.txt
```

### **2. Configure GCP Authentication**

## Option A: Service Account Key

```
export GCP_CREDS="path/to/key.json"
```

## Option B: OAuth2 (Interactive)

```
gcloud auth application-default login
```


## Option C: Using gcloud CLI (Experimental Features)

```
gcloud auth login
```

### 3. Install the BloodHound extension

In BloodHound 9.9 or later, open **Administration > OpenGraph Management** and upload [the GCP-Hound extension bundle](extension/GCP-Hound-Community-v1.0.0.zip) before importing collector output. The bundle installs the [schema](extension/schema.json) and the [saved queries](extension/saved_queries.json).

#### Upgrade from 1.1.2 or earlier

Delete the old GCP-Hound graph data and Cypher queries. Install the extension bundle, run the updated collector, and ingest the new output.

---

## Usage

### **Basic Analysis**

### **4. Run GCP-Hound Analysis**

```
python3 gcp-hound.py
```

### Verbose output (recommended for first runs)

```
python3 gcp-hound.py -v
```

### Target specific project

```
python3 gcp-hound.py -p my-gcp-project
```

### Debug mode for troubleshooting

```
python3 gcp-hound.py -d
```

### Custom output directory

```
python3 gcp-hound.py -o /path/to/output
```

### Impersonate service account

```
python3 gcp-hound.py -i service@project.iam.gserviceaccount.com
```

### Quiet mode (minimal output)

```
python3 gcp-hound.py -q
```

### **4. Import to BloodHound**
- Generated file: `./output/gcp-bhopengraph.json`
- Upload via BloodHound UI file import
- Explore interactive attack graphs

---

### **Analysis Phases**

GCP-Hound performs analysis in **6 comprehensive phases**:

1. 🔍 **Authentication & Project Discovery** – Validate credentials and discover projects
2. 📊 **API Capability Assessment** – Determine available GCP APIs and permissions
3. 🗂️ **Resource Enumeration** – Discover service accounts, storage, BigQuery, GKE, compute, and logging resources
4. 🔐 **Privilege Analysis** – Analyze service account permissions, logging access, and key access capabilities
5. 🚨 **Privilege Escalation Detection** – Identify critical attack paths and escalation opportunities, including logging-based risks
6. 📈 **BloodHound Export** – Generate structured OpenGraph JSON

### **BloodHound Import**

After analysis completes:

1. Locate the generated file: `./output/gcp-bhopengraph.json`
2. Open BloodHound web interface
3. Navigate to "Data Collection" → "File Ingest"
4. Upload the JSON file
5. Explore your GCP attack surface!

---

## Node and edge kinds

The [schema](extension/schema.json) lists the ten node kinds used by the exporter. GCP resources can carry both a specific kind and `GCP_Resource`. The schema also lists edge kinds and their traversability for native pathfinding.

### Graph model

This example shows four common connections. Solid arrows are traversable in BloodHound pathfinding. Dashed arrows are non-traversable.

```mermaid
flowchart LR
    User["GCP_User"]
    Account["GCP_ServiceAccount"]
    Project["GCP_Project"]
    Bucket["GCP_Bucket"]
    Sink["GCP_LogSink"]

    User -->|"GCP_CanGetAccessToken"| Account
    Project -. "GCP_ContainsServiceAccount" .-> Account
    Project -. "GCP_OwnsStorageBucket" .-> Bucket
    Account -. "GCP_CanWriteToLogSink" .-> Sink
```

<details>
<summary>Edge reference</summary>

| Edge kind | Start node kind | End node kind | Traversable |
| --- | --- | --- | --- |
| `GCP_CanCreateKeys` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | Yes |
| `GCP_CanGetAccessToken` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | Yes |
| `GCP_CanModifyIamPolicy` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | Yes |
| `GCP_CanSignBlob` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | Yes |
| `GCP_CanSignJWT` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | Yes |
| `GCP_CanImpersonate` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | No |
| `GCP_CanListKeys` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | No |
| `GCP_CanManageSA` | `GCP_User`, `GCP_ServiceAccount` | `GCP_ServiceAccount` | No |
| `GCP_HasRoleOnProject` | `GCP_User`, `GCP_ServiceAccount` | `GCP_Project` | No |
| `GCP_OwnsProject` | `GCP_User`, `GCP_ServiceAccount` | `GCP_Project` | No |
| `GCP_MemberOfProject` | `GCP_User` | `GCP_Project` | No |
| `GCP_HighPrivilegeServiceAccount` | `GCP_ServiceAccount` | `GCP_Project` | No |
| `GCP_ContainsServiceAccount` | `GCP_Project` | `GCP_ServiceAccount` | No |
| `GCP_HasGoogleOwnedSA` | `GCP_Project` | `GCP_GoogleManagedSA` | No |
| `GCP_OwnsStorageBucket` | `GCP_Project` | `GCP_Bucket` | No |
| `GCP_OwnsDataset` | `GCP_Project` | `GCP_Dataset` | No |
| `GCP_CanAccessLogStream` | `GCP_User`, `GCP_ServiceAccount` | `GCP_LogSink` | No |
| `GCP_CanViewSensitiveLogs` | `GCP_User`, `GCP_ServiceAccount` | `GCP_LogSink` | No |
| `GCP_CanWriteToLogSink` | `GCP_ServiceAccount` | `GCP_LogSink` | No |

</details>

Google-managed service accounts also carry the `GCP_ServiceAccount` kind. The exporter can include `GCP_LogBucket`, `GCP_LogMetric`, and fallback `GCP_Resource` nodes as inventory without connecting edges. The exporter emits edges only when it can resolve both endpoints. The [schema](extension/schema.json) lists all declared edge kinds.

### **Understanding Attack Paths**

GCP-Hound focuses on discovering privilege escalation opportunities through:

- **Service Account Key Creation** → Direct credential access → Full service account privileges
- **Cross-Project Impersonation** → Privilege escalation across GCP projects  
- **Storage Bucket Access** → Data exfiltration or modification capabilities
- **BigQuery Data Access** → Sensitive data exposure and analysis

---

## 🎨 BloodHound Visualization

### Pathfinding

The schema uses account credential and service account IAM policy edges for native pathfinding. Inspect resource hierarchy, service account attachment, and other contextual edges in Cypher.

### **Useful BloodHound Queries**

Find the existing Cypher examples in [saved_queries.json](extension/saved_queries.json). After installing the bundle and importing data, open **Explore > Cypher** to run the saved queries. You can also browse the published queries in the [BloodHound Query Library](https://queries.specterops.io/?source=https%3A%2F%2Fraw.githubusercontent.com%2FF41zK4r1m%2FGCP-Hound%2Frefs%2Fheads%2Fmain%2Fextension%2Fsaved_queries.json&sourceLabel=GCP-Hound).

<img width="1146" height="723" alt="image" src="https://github.com/user-attachments/assets/cd86829b-1628-4c6f-8d46-a107ecb36a0c" />

<img width="1800" height="605" alt="image" src="https://github.com/user-attachments/assets/9710a6e1-72e8-4eb0-acd7-ad33378b7643" />

---

## 📈 Sample Output

```
[*] Phase 1: Authentication & Project Discovery
✅ Authenticated as: user@example-project.iam.gserviceaccount.com
✅ Discovered 1 accessible projects

[*] Phase 2: Identity Enumeration
✅ Found 7 service accounts
✅ Discovered 2 users, 1 groups

[*] Phase 3: Resource Discovery
✅ Enumerated 1 storage buckets
✅ Found 1 BigQuery datasets

[*] Phase 4: Service Account Key Access Analysis
🚨 CRITICAL: Can create keys for 7 service accounts - PRIVILEGE ESCALATION POSSIBLE

[*] Phase 5: Comprehensive Privilege Escalation Analysis
💀 CRITICAL escalation targets: 7
⚠️ HIGH-risk escalation targets: 7

[*] Phase 6: BloodHound Integration
✅ Generated OpenGraph JSON
✅ FINAL RESULT: 10 nodes, 24 edges
📁 File: ./output/gcp-bhopengraph.json
```

---

## 🔒 Security & Ethics

**⚠️ Only use on GCP environments you own or have explicit authorization to test**

---

## 🛠️ Development & Contribution

Contributions are welcome! This project is a learning exercise, and I appreciate:

- Bug reports and feature requests
- Code contributions and improvements
- Documentation enhancements
- Testing in different GCP environments

Please feel free to:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## 🔮 Roadmap & TODO

### **Immediate Priorities**
- [ ] **Work on integrating with AD objects** - Connect GCP identities with Active Directory  
- [ ] **Work on adding more recon features and detailing** - Expand enumeration capabilities
- [ ] Expand detail level for logging privilege analysis, relationship mapping

### **Upcoming Features**
- [ ] **Pub/Sub & Messaging** - Topics, subscriptions, and Cloud Tasks enumeration
- [ ] **Advanced Serverless** - Cloud Functions, Cloud Run, and App Engine analysis
- [ ] **Enhanced Networking** - Load balancers, CDN, and interconnect discovery
---

## 🛠️ Project Structure

```
GCP-Hound/
├── bloodhound/
│   ├── __init__.py
│   └── json_builder.py
│
├── collectors/
│   ├── __init__.py
│   ├── bigquery_collector.py
│   ├── bucket_collector.py
│   ├── cloudfunctions_collector.py
│   ├── cloudsql_collector.py
│   ├── compute_collector.py
│   ├── discovery.py
│   ├── edge_builder.py
│   ├── folder_collector.py
│   ├── gke_collector.py
│   ├── iam_collector.py
│   ├── logging_collector.py 
│   ├── org_collector.py
│   ├── privesc_analyzer.py
│   ├── project_collector.py
│   ├── pubsub_collector.py
│   ├── sa_key_analyzer.py
│   ├── secret_collector.py
│   ├── service_account_collector.py
│   ├── user_collector.py
│   ├── users_groups_collector.py
│   └── util.py
│
├── utils/
|   ├── id_utils.py
│   └── auth.py
│
├── .gitignore
├── LICENSE
├── README.md
├── gcp-hound.py
├── extension/
│   ├── GCP-Hound-Community-v1.0.0.zip
│   ├── saved_queries.json
│   └── schema.json
└── requirements.txt
```

---

## 📞 Support & Contact

- 🐛 **Issues**: [GitHub Issues](https://github.com/F41zK4r1m/GCP-Hound/issues)
- 💬 **Discussions**: [GitHub Discussions](https://github.com/F41zK4r1m/GCP-Hound/discussions)

---

<div align="center">

**🎯 Enhance your GCP security posture with GCP-Hound!**

*Built as a learning project for the cybersecurity community*

</div>
