import crypto from 'crypto';
import type { SupabaseClient } from '@supabase/supabase-js';

type Row = Record<string, unknown>;

interface AuthUserRecord {
  id: string;
  email: string;
  password: string;
  banned: boolean;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_1_ID = '22222222-2222-4222-8222-222222222222';
const ANALYST_2_ID = '22222222-2222-4222-8222-222222222223';
const ANALYST_3_ID = '22222222-2222-4222-8222-222222222224';
const EMPLOYEE_1_ID = '33333333-3333-4333-8333-333333333333';
const SUSPENDED_ID = '44444444-4444-4444-8444-444444444444';

const ASSET_SSO_ID = 'a1111111-1111-4111-8111-111111111101';
const ASSET_S3_ID = 'a1111111-1111-4111-8111-111111111102';
const ASSET_MAIL_ID = 'a1111111-1111-4111-8111-111111111103';
const ASSET_BUILD_ID = 'a1111111-1111-4111-8111-111111111104';
const ASSET_K8S_ID = 'a1111111-1111-4111-8111-111111111105';
const ASSET_BASTION_ID = 'a1111111-1111-4111-8111-111111111106';
const ASSET_PG_ID = 'a1111111-1111-4111-8111-111111111107';
const ASSET_MAC_ID = 'a1111111-1111-4111-8111-111111111108';

const INC_1_ID = 'b1111111-1111-4111-8111-111111111101';
const INC_2_ID = 'b1111111-1111-4111-8111-111111111102';
const INC_3_ID = 'b1111111-1111-4111-8111-111111111103';
const INC_4_ID = 'b1111111-1111-4111-8111-111111111104';
const INC_5_ID = 'b1111111-1111-4111-8111-111111111105';
const INC_6_ID = 'b1111111-1111-4111-8111-111111111106';

const VULN_1_ID = 'c1111111-1111-4111-8111-111111111101';
const VULN_2_ID = 'c1111111-1111-4111-8111-111111111102';
const VULN_3_ID = 'c1111111-1111-4111-8111-111111111103';
const VULN_4_ID = 'c1111111-1111-4111-8111-111111111104';
const VULN_5_ID = 'c1111111-1111-4111-8111-111111111105';

function isoHoursAgo(hours: number): string {
  return new Date(Date.now() - hours * 3600_000).toISOString();
}

function isoHoursFromNow(hours: number): string {
  return new Date(Date.now() + hours * 3600_000).toISOString();
}

const DEFAULT_DEMO_PASSWORD = 'CyberGuard2026!';

function createSeededStore() {
  const authUsers = new Map<string, AuthUserRecord>([
    [ADMIN_ID, { id: ADMIN_ID, email: 'admin@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: false }],
    [ANALYST_1_ID, { id: ANALYST_1_ID, email: 'analyst@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: false }],
    [ANALYST_2_ID, { id: ANALYST_2_ID, email: 'm.thorne@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: false }],
    [ANALYST_3_ID, { id: ANALYST_3_ID, email: 'p.nair@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: false }],
    [EMPLOYEE_1_ID, { id: EMPLOYEE_1_ID, email: 'employee@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: false }],
    [SUSPENDED_ID, { id: SUSPENDED_ID, email: 'v.reyes@cyberguard.io', password: DEFAULT_DEMO_PASSWORD, banned: true }],
  ]);

  const activeAccessTokens = new Map<string, string>();
  const activeRefreshTokens = new Map<string, string>();

  const tables: Record<string, Row[]> = {
    profiles: [
      {
        id: ADMIN_ID,
        email: 'admin@cyberguard.io',
        full_name: 'Sophia Alvarez',
        role: 'Admin',
        department: 'Security Leadership',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(0.1),
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(0.1),
      },
      {
        id: ANALYST_1_ID,
        email: 'analyst@cyberguard.io',
        full_name: 'Elena Vance',
        role: 'Security Analyst',
        department: 'SOC Tier 3',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(0.2),
        created_at: isoHoursAgo(700),
        updated_at: isoHoursAgo(0.2),
      },
      {
        id: ANALYST_2_ID,
        email: 'm.thorne@cyberguard.io',
        full_name: 'Marcus Thorne',
        role: 'Security Analyst',
        department: 'Cloud SecOps',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(0.5),
        created_at: isoHoursAgo(680),
        updated_at: isoHoursAgo(0.5),
      },
      {
        id: ANALYST_3_ID,
        email: 'p.nair@cyberguard.io',
        full_name: 'Priya Nair',
        role: 'Security Analyst',
        department: 'Threat Intelligence',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(1.2),
        created_at: isoHoursAgo(660),
        updated_at: isoHoursAgo(1.2),
      },
      {
        id: EMPLOYEE_1_ID,
        email: 'employee@cyberguard.io',
        full_name: 'David Kim',
        role: 'Employee',
        department: 'Finance Operations',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(0.8),
        created_at: isoHoursAgo(600),
        updated_at: isoHoursAgo(0.8),
      },
      {
        id: SUSPENDED_ID,
        email: 'v.reyes@cyberguard.io',
        full_name: 'Victor Reyes',
        role: 'Employee',
        department: 'Vendor Contractor',
        status: 'Suspended',
        mfa_enabled: true,
        last_active_at: isoHoursAgo(240),
        created_at: isoHoursAgo(500),
        updated_at: isoHoursAgo(240),
      },
    ],
    assets: [
      {
        id: ASSET_SSO_ID,
        hostname: 'sso-gateway-eu-01.prod',
        environment: 'Production',
        asset_type: 'Gateway',
        owner_team: 'Identity Infrastructure',
        criticality: 'Critical',
        ip_address: '10.24.1.10',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_S3_ID,
        hostname: 'aws-prod-datalake-04',
        environment: 'Production',
        asset_type: 'Cloud Storage',
        owner_team: 'Data Engineering',
        criticality: 'Critical',
        ip_address: '10.40.8.22',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_MAIL_ID,
        hostname: 'mail-relay-02.corp',
        environment: 'Corporate',
        asset_type: 'Server',
        owner_team: 'Corporate IT',
        criticality: 'High',
        ip_address: '10.18.4.15',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_MAC_ID,
        hostname: 'mac-eng-4412.corp',
        environment: 'Corporate',
        asset_type: 'Workstation',
        owner_team: 'Corporate IT',
        criticality: 'Medium',
        ip_address: '172.16.44.81',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_BUILD_ID,
        hostname: 'build-runner-lx-19',
        environment: 'Staging',
        asset_type: 'Server',
        owner_team: 'Release Engineering',
        criticality: 'High',
        ip_address: '10.42.18.93',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_K8S_ID,
        hostname: 'k8s-stg-worker-07',
        environment: 'Staging',
        asset_type: 'Container Cluster',
        owner_team: 'Kubernetes Ops',
        criticality: 'Medium',
        ip_address: '10.104.9.211',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_BASTION_ID,
        hostname: 'bastion-us-east-02',
        environment: 'Production',
        asset_type: 'Gateway',
        owner_team: 'Edge Networking',
        criticality: 'Critical',
        ip_address: '10.12.0.5',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
      {
        id: ASSET_PG_ID,
        hostname: 'pg-primary-eu-01.prod',
        environment: 'Production',
        asset_type: 'Database',
        owner_team: 'Data Engineering',
        criticality: 'Critical',
        ip_address: '10.40.2.8',
        created_at: isoHoursAgo(720),
        updated_at: isoHoursAgo(720),
      },
    ],
    incidents: [
      {
        id: INC_1_ID,
        incident_code: 'INC-4821',
        title: 'Suspicious OAuth Token Replay on SSO Gateway',
        severity: 'Critical',
        status: 'Investigating',
        vector: 'Identity & Access',
        mitre_tactic: 'TA0006 · Credential Access',
        source_ip: '185.220.101.44',
        summary: 'Repeated refresh token exchanges detected from an anomalous ASN in Frankfurt within 90 seconds of an initial corporate login.',
        evidence_path: null,
        asset_id: ASSET_SSO_ID,
        reporter_id: ANALYST_1_ID,
        assignee_id: ANALYST_1_ID,
        sla_due_at: isoHoursFromNow(0.5),
        resolved_at: null,
        created_at: isoHoursAgo(2),
        updated_at: isoHoursAgo(1),
      },
      {
        id: INC_2_ID,
        incident_code: 'INC-4820',
        title: 'Anomalous Outbound S3 Bucket Exfiltration Spike',
        severity: 'Critical',
        status: 'Contained',
        vector: 'Cloud Storage',
        mitre_tactic: 'TA0010 · Exfiltration',
        source_ip: '52.94.236.118',
        summary: 'IAM service role initiated 4.2 GB GetObject burst outside scheduled ETL window. Role session revoked and VPC egress restricted.',
        evidence_path: null,
        asset_id: ASSET_S3_ID,
        reporter_id: ANALYST_2_ID,
        assignee_id: ANALYST_2_ID,
        sla_due_at: isoHoursAgo(4),
        resolved_at: null,
        created_at: isoHoursAgo(6),
        updated_at: isoHoursAgo(5),
      },
      {
        id: INC_3_ID,
        incident_code: 'INC-4819',
        title: 'Spear-Phishing Campaign Targeting Finance Payroll',
        severity: 'High',
        status: 'Open',
        vector: 'Email & Phishing',
        mitre_tactic: 'TA0001 · Initial Access',
        source_ip: '91.199.212.52',
        summary: 'Six finance team members received lookalike invoice PDF links pointing to a newly registered credential harvester domain.',
        evidence_path: null,
        asset_id: ASSET_MAIL_ID,
        reporter_id: EMPLOYEE_1_ID,
        assignee_id: ANALYST_3_ID,
        sla_due_at: isoHoursFromNow(2),
        resolved_at: null,
        created_at: isoHoursAgo(9),
        updated_at: isoHoursAgo(8),
      },
      {
        id: INC_4_ID,
        incident_code: 'INC-4818',
        title: 'Privilege Escalation Attempt via Sudoers Misconfiguration',
        severity: 'High',
        status: 'Investigating',
        vector: 'Endpoint & Host',
        mitre_tactic: 'TA0004 · Privilege Escalation',
        source_ip: '10.42.18.93',
        summary: 'CI runner user attempted binary replacement in /usr/local/bin to trigger elevated helper script execution.',
        evidence_path: null,
        asset_id: ASSET_BUILD_ID,
        reporter_id: ANALYST_1_ID,
        assignee_id: ANALYST_1_ID,
        sla_due_at: isoHoursFromNow(3),
        resolved_at: null,
        created_at: isoHoursAgo(20),
        updated_at: isoHoursAgo(18),
      },
      {
        id: INC_5_ID,
        incident_code: 'INC-4817',
        title: 'Container Escape Probe in Staging Kubernetes Node',
        severity: 'Medium',
        status: 'Resolved',
        vector: 'Container Runtime',
        mitre_tactic: 'TA0002 · Execution',
        source_ip: '10.104.9.211',
        summary: 'Unprivileged pod attempted to mount host procfs namespace. Admission webhook blocked and image quarantined.',
        evidence_path: null,
        asset_id: ASSET_K8S_ID,
        reporter_id: ANALYST_2_ID,
        assignee_id: ANALYST_2_ID,
        sla_due_at: isoHoursAgo(10),
        resolved_at: isoHoursAgo(34),
        created_at: isoHoursAgo(36),
        updated_at: isoHoursAgo(34),
      },
      {
        id: INC_6_ID,
        incident_code: 'INC-4816',
        title: 'Unapproved Browser Extension Telemetry Beacon',
        severity: 'Low',
        status: 'Resolved',
        vector: 'Endpoint & Host',
        mitre_tactic: 'TA0011 · Command & Control',
        source_ip: '172.16.44.81',
        summary: 'Developer workstation queried blacklisted analytics domain from Chrome extension. Extension removed via MDM policy.',
        evidence_path: null,
        asset_id: ASSET_MAC_ID,
        reporter_id: EMPLOYEE_1_ID,
        assignee_id: ANALYST_3_ID,
        sla_due_at: isoHoursAgo(24),
        resolved_at: isoHoursAgo(60),
        created_at: isoHoursAgo(64),
        updated_at: isoHoursAgo(60),
      },
    ],
    incident_comments: [
      {
        id: 'd1111111-1111-4111-8111-111111111101',
        incident_id: INC_1_ID,
        author_id: ANALYST_1_ID,
        body: 'Revoked active OAuth refresh token family and enabled step-up MFA challenge for EU gateway.',
        is_internal: false,
        created_at: isoHoursAgo(1.5),
      },
      {
        id: 'd1111111-1111-4111-8111-111111111102',
        incident_id: INC_1_ID,
        author_id: ANALYST_1_ID,
        body: 'SOC internal note: ASN AS205100 matches known TOR exit cluster; monitoring sibling IdP logs.',
        is_internal: true,
        created_at: isoHoursAgo(1.2),
      },
      {
        id: 'd1111111-1111-4111-8111-111111111103',
        incident_id: INC_3_ID,
        author_id: EMPLOYEE_1_ID,
        body: 'Forwarded the suspicious payroll PDF email headers to security triage.',
        is_internal: false,
        created_at: isoHoursAgo(8.5),
      },
      {
        id: 'd1111111-1111-4111-8111-111111111104',
        incident_id: INC_3_ID,
        author_id: ANALYST_3_ID,
        body: 'Sandbox detonation confirmed credential harvester; blocking domain at DNS sinkhole.',
        is_internal: true,
        created_at: isoHoursAgo(7.5),
      },
    ],
    vulnerabilities: [
      {
        id: VULN_1_ID,
        cve: 'CVE-2026-21488',
        title: 'OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read',
        severity: 'Critical',
        cvss: 9.8,
        status: 'In Remediation',
        affected_package: 'openssl 3.2.1 -> 3.2.4',
        owner_team: 'Platform Infrastructure',
        recommendation: 'Upgrade OpenSSL to 3.2.4 across EU and US ingress gateways; maintain virtual WAF inspection rule.',
        source: 'NVD',
        discovered_at: isoHoursAgo(48),
        due_date: isoHoursFromNow(48),
        created_at: isoHoursAgo(48),
        updated_at: isoHoursAgo(12),
      },
      {
        id: VULN_2_ID,
        cve: 'CVE-2026-19842',
        title: 'PostgreSQL Logical Replication Role Bypass',
        severity: 'Critical',
        cvss: 9.1,
        status: 'Unpatched',
        affected_package: 'postgresql-server 16.4',
        owner_team: 'Data Engineering',
        recommendation: 'Upgrade primary and replica PostgreSQL clusters to 16.6 during scheduled 02:00 UTC maintenance window.',
        source: 'NVD',
        discovered_at: isoHoursAgo(72),
        due_date: isoHoursFromNow(36),
        created_at: isoHoursAgo(72),
        updated_at: isoHoursAgo(72),
      },
      {
        id: VULN_3_ID,
        cve: 'CVE-2026-18410',
        title: 'Nginx HTTP/2 Stream Reset Resource Exhaustion',
        severity: 'High',
        cvss: 8.2,
        status: 'Mitigated',
        affected_package: 'nginx-ingress 1.11.0',
        owner_team: 'Edge Networking',
        recommendation: 'Cap max concurrent streams at 100 per connection and deploy upstream ingress chart 1.11.3.',
        source: 'OSV',
        discovered_at: isoHoursAgo(96),
        due_date: isoHoursFromNow(120),
        created_at: isoHoursAgo(96),
        updated_at: isoHoursAgo(24),
      },
      {
        id: VULN_4_ID,
        cve: 'CVE-2026-17205',
        title: 'Node.js Undici Proxy Header Injection',
        severity: 'High',
        cvss: 7.5,
        status: 'In Remediation',
        affected_package: 'undici 6.19.2',
        owner_team: 'Core Backend',
        recommendation: 'Update undici dependency to >= 6.20.1 across backend microservices.',
        source: 'OSV',
        discovered_at: isoHoursAgo(120),
        due_date: isoHoursFromNow(168),
        created_at: isoHoursAgo(120),
        updated_at: isoHoursAgo(24),
      },
      {
        id: VULN_5_ID,
        cve: 'CVE-2026-16031',
        title: 'Containerd Shim Directory Traversal on Image Unpack',
        severity: 'Medium',
        cvss: 6.4,
        status: 'Patched',
        affected_package: 'containerd 1.7.21',
        owner_team: 'Kubernetes Ops',
        recommendation: 'Rebuild and rotate worker node AMIs with patched containerd runtime.',
        source: 'Scanner',
        discovered_at: isoHoursAgo(168),
        due_date: isoHoursAgo(24),
        created_at: isoHoursAgo(168),
        updated_at: isoHoursAgo(30),
      },
    ],
    asset_vulnerabilities: [
      {
        id: 'e1111111-1111-4111-8111-111111111101',
        asset_id: ASSET_SSO_ID,
        vulnerability_id: VULN_1_ID,
        patch_status: 'In Remediation',
        detected_at: isoHoursAgo(48),
        patched_at: null,
      },
      {
        id: 'e1111111-1111-4111-8111-111111111102',
        asset_id: ASSET_BASTION_ID,
        vulnerability_id: VULN_1_ID,
        patch_status: 'In Remediation',
        detected_at: isoHoursAgo(48),
        patched_at: null,
      },
      {
        id: 'e1111111-1111-4111-8111-111111111103',
        asset_id: ASSET_BASTION_ID,
        vulnerability_id: VULN_3_ID,
        patch_status: 'Mitigated',
        detected_at: isoHoursAgo(96),
        patched_at: null,
      },
      {
        id: 'e1111111-1111-4111-8111-111111111104',
        asset_id: ASSET_PG_ID,
        vulnerability_id: VULN_2_ID,
        patch_status: 'Unpatched',
        detected_at: isoHoursAgo(72),
        patched_at: null,
      },
      {
        id: 'e1111111-1111-4111-8111-111111111105',
        asset_id: ASSET_K8S_ID,
        vulnerability_id: VULN_5_ID,
        patch_status: 'Patched',
        detected_at: isoHoursAgo(168),
        patched_at: isoHoursAgo(30),
      },
    ],
    notifications: [
      {
        id: 'f1111111-1111-4111-8111-111111111101',
        user_id: ADMIN_ID,
        title: 'Critical Incident SLA Threshold Approaching',
        description: 'INC-4821 (Suspicious OAuth Token Replay) has 30 minutes remaining before Tier-1 escalation.',
        severity: 'Critical',
        category: 'SLA Escalation',
        is_read: false,
        target_resource: `incidents/${INC_1_ID}`,
        created_at: isoHoursAgo(0.3),
      },
      {
        id: 'f1111111-1111-4111-8111-111111111102',
        user_id: ADMIN_ID,
        title: 'Zero-Day Advisory: CVE-2026-21488 (CVSS 9.8)',
        description: 'Production ingress gateways match affected OpenSSL 3.2.1 build. Virtual WAF patch active.',
        severity: 'Critical',
        category: 'Vulnerability',
        is_read: false,
        target_resource: `vulnerabilities/${VULN_1_ID}`,
        created_at: isoHoursAgo(1.5),
      },
      {
        id: 'f1111111-1111-4111-8111-111111111103',
        user_id: ANALYST_1_ID,
        title: 'Critical Incident Assigned: INC-4821',
        description: 'Suspicious OAuth Token Replay on SSO Gateway requires Tier-3 containment verification.',
        severity: 'Critical',
        category: 'Threat Alert',
        is_read: false,
        target_resource: `incidents/${INC_1_ID}`,
        created_at: isoHoursAgo(1.8),
      },
      {
        id: 'f1111111-1111-4111-8111-111111111104',
        user_id: ANALYST_1_ID,
        title: 'Zero-Day Advisory: CVE-2026-19842 (CVSS 9.1)',
        description: 'PostgreSQL logical replication vulnerability detected on pg-primary-eu-01.prod.',
        severity: 'Critical',
        category: 'Vulnerability',
        is_read: true,
        target_resource: `vulnerabilities/${VULN_2_ID}`,
        created_at: isoHoursAgo(12),
      },
      {
        id: 'f1111111-1111-4111-8111-111111111105',
        user_id: EMPLOYEE_1_ID,
        title: 'Incident Update: INC-4819 Under Review',
        description: 'Your phishing report has been triaged by Threat Intelligence (Priya Nair).',
        severity: 'High',
        category: 'Threat Alert',
        is_read: false,
        target_resource: `incidents/${INC_3_ID}`,
        created_at: isoHoursAgo(7),
      },
    ],
    audit_logs: [
      {
        id: '01111111-1111-4111-8111-111111111101',
        actor_id: ANALYST_1_ID,
        actor_name: 'Elena Vance',
        actor_role: 'Security Analyst',
        action: 'INCIDENT_ESCALATED',
        resource: `incidents/${INC_1_ID}`,
        ip_address: '10.24.8.14',
        outcome: 'Success',
        detail: 'Changed severity High -> Critical and assigned Tier-3 containment playbook',
        metadata: { incidentCode: 'INC-4821' },
        created_at: isoHoursAgo(1.2),
      },
      {
        id: '01111111-1111-4111-8111-111111111102',
        actor_id: ANALYST_2_ID,
        actor_name: 'Marcus Thorne',
        actor_role: 'Security Analyst',
        action: 'IAM_SESSION_REVOKED',
        resource: 'profiles/datalake-etl-prod',
        ip_address: '10.24.8.29',
        outcome: 'Success',
        detail: 'Terminated 3 active temporary STS tokens during containment',
        metadata: {},
        created_at: isoHoursAgo(4.5),
      },
      {
        id: '01111111-1111-4111-8111-111111111103',
        actor_id: null,
        actor_name: 'Unknown External',
        actor_role: 'Unauthenticated',
        action: 'OAUTH_TOKEN_REPLAY',
        resource: 'auth/sso-gateway-eu-01.prod',
        ip_address: '185.220.101.44',
        outcome: 'Blocked',
        detail: 'Token binding mismatch detected; conditional access policy denied session',
        metadata: {},
        created_at: isoHoursAgo(6.0),
      },
      {
        id: '01111111-1111-4111-8111-111111111104',
        actor_id: ADMIN_ID,
        actor_name: 'Sophia Alvarez',
        actor_role: 'Admin',
        action: 'MFA_POLICY_UPDATED',
        resource: 'users/finance-payroll',
        ip_address: '10.24.2.10',
        outcome: 'Success',
        detail: 'Enforced WebAuthn FIDO2 security key requirement across 42 principals',
        metadata: {},
        created_at: isoHoursAgo(14),
      },
      {
        id: '01111111-1111-4111-8111-111111111105',
        actor_id: ADMIN_ID,
        actor_name: 'Sophia Alvarez',
        actor_role: 'Admin',
        action: 'USER_SUSPENDED',
        resource: `profiles/${SUSPENDED_ID}`,
        ip_address: '10.24.2.10',
        outcome: 'Success',
        detail: 'Suspended contractor account v.reyes@cyberguard.io upon contract end date',
        metadata: { targetUserId: SUSPENDED_ID },
        created_at: isoHoursAgo(28),
      },
    ],
  };

  return { authUsers, activeAccessTokens, activeRefreshTokens, tables };
}

const store = createSeededStore();

function splitTopLevelCommas(expr: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function matchIlike(value: unknown, pattern: string): boolean {
  if (value === null || value === undefined) return false;
  const str = String(value).toLowerCase();
  const clean = pattern.replace(/^%|%$/g, '').toLowerCase();
  if (!clean) return true;
  if (pattern.startsWith('%') && pattern.endsWith('%')) {
    return str.includes(clean);
  }
  if (pattern.startsWith('%')) {
    return str.endsWith(clean);
  }
  if (pattern.endsWith('%')) {
    return str.startsWith(clean);
  }
  return str === clean;
}

function evaluateOrClause(row: Row, clause: string): boolean {
  const ilikeMatch = /^([a-zA-Z0-9_]+)\.ilike\.(.+)$/.exec(clause);
  if (ilikeMatch) {
    return matchIlike(row[ilikeMatch[1]], ilikeMatch[2]);
  }
  const inMatch = /^([a-zA-Z0-9_]+)\.in\.\(([^)]*)\)$/.exec(clause);
  if (inMatch) {
    const vals = inMatch[2]
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    return vals.includes(String(row[inMatch[1]] ?? ''));
  }
  const eqMatch = /^([a-zA-Z0-9_]+)\.eq\.(.+)$/.exec(clause);
  if (eqMatch) {
    return String(row[eqMatch[1]] ?? '') === eqMatch[2];
  }
  return false;
}

function checkUniqueConstraint(tableName: string, candidate: Row, ignoreId?: string): { code: string; message: string } | null {
  const rows = store.tables[tableName] ?? [];
  const uniqueCols: Record<string, string[]> = {
    profiles: ['email'],
    assets: ['hostname'],
    incidents: ['incident_code'],
    vulnerabilities: ['cve'],
  };
  for (const col of uniqueCols[tableName] ?? []) {
    const val = candidate[col];
    if (val === undefined || val === null) continue;
    const dup = rows.find(
      (r) => String(r.id) !== String(ignoreId ?? '') && String(r[col]).toLowerCase() === String(val).toLowerCase(),
    );
    if (dup) {
      return {
        code: '23505',
        message: `duplicate key value violates unique constraint "${tableName}_${col}_key"`,
      };
    }
  }
  return null;
}

function createQueryBuilder(tableName: string) {
  type Op = 'select' | 'insert' | 'update' | 'upsert' | 'delete';
  let op: Op = 'select';
  let wantCount = false;
  let wantSingle = false;
  let payload: Row | Row[] | null = null;
  let onConflictCol = 'id';
  const filters: Array<(row: Row) => boolean> = [];
  let orderByCol: string | null = null;
  let orderAsc = true;
  let rangeStart: number | null = null;
  let rangeEnd: number | null = null;
  let limitCount: number | null = null;

  function applyFiltersAndSort(rows: Row[]): Row[] {
    let matched = rows.filter((r) => filters.every((fn) => fn(r)));
    if (orderByCol) {
      const col = orderByCol;
      matched = [...matched].sort((a, b) => {
        const va = a[col];
        const vb = b[col];
        if (va === vb) return 0;
        if (va === null || va === undefined) return orderAsc ? -1 : 1;
        if (vb === null || vb === undefined) return orderAsc ? 1 : -1;
        if (typeof va === 'number' && typeof vb === 'number') {
          return orderAsc ? va - vb : vb - va;
        }
        const cmp = String(va).localeCompare(String(vb));
        return orderAsc ? cmp : -cmp;
      });
    }
    return matched;
  }

  async function execute(): Promise<{ data: unknown; error: { code?: string; message: string } | null; count?: number }> {
    const table = store.tables[tableName];
    if (!table) {
      return { data: null, error: { message: `Table ${tableName} does not exist` } };
    }

    if (op === 'select') {
      const matched = applyFiltersAndSort(table);
      const totalCount = matched.length;
      let sliced = matched;
      if (rangeStart !== null && rangeEnd !== null) {
        sliced = matched.slice(rangeStart, rangeEnd + 1);
      } else if (limitCount !== null) {
        sliced = matched.slice(0, limitCount);
      }

      if (wantSingle) {
        if (sliced.length === 0) {
          return { data: null, error: { message: 'Row not found' } };
        }
        return { data: { ...sliced[0] }, error: null };
      }

      return {
        data: sliced.map((r) => ({ ...r })),
        error: null,
        ...(wantCount ? { count: totalCount } : {}),
      };
    }

    if (op === 'insert') {
      const items = Array.isArray(payload) ? payload : payload ? [payload] : [];
      const inserted: Row[] = [];
      const now = new Date().toISOString();

      for (const raw of items) {
        const row: Row = {
          id: typeof raw.id === 'string' && raw.id ? raw.id : crypto.randomUUID(),
          created_at: raw.created_at ?? now,
          ...raw,
        };
        if (
          (tableName === 'profiles' ||
            tableName === 'assets' ||
            tableName === 'incidents' ||
            tableName === 'vulnerabilities') &&
          !row.updated_at
        ) {
          row.updated_at = now;
        }
        if (tableName === 'vulnerabilities' && !row.discovered_at) {
          row.discovered_at = now;
        }
        if (tableName === 'asset_vulnerabilities' && !row.detected_at) {
          row.detected_at = now;
        }
        const uniqueErr = checkUniqueConstraint(tableName, row);
        if (uniqueErr) {
          return { data: null, error: uniqueErr };
        }
        table.push(row);
        inserted.push({ ...row });
      }

      if (wantSingle) {
        return { data: inserted[0] ?? null, error: inserted[0] ? null : { message: 'Insert failed' } };
      }
      return { data: inserted, error: null };
    }

    if (op === 'upsert') {
      const items = Array.isArray(payload) ? payload : payload ? [payload] : [];
      const saved: Row[] = [];
      const now = new Date().toISOString();

      for (const raw of items) {
        const conflictKey = raw[onConflictCol];
        const idx =
          conflictKey !== undefined
            ? table.findIndex((r) => String(r[onConflictCol]) === String(conflictKey))
            : -1;
        if (idx >= 0) {
          const updated: Row = {
            ...table[idx],
            ...raw,
            updated_at: now,
          };
          table[idx] = updated;
          saved.push({ ...updated });
        } else {
          const row: Row = {
            id: typeof raw.id === 'string' && raw.id ? raw.id : crypto.randomUUID(),
            created_at: raw.created_at ?? now,
            updated_at: now,
            ...raw,
          };
          const uniqueErr = checkUniqueConstraint(tableName, row);
          if (uniqueErr) {
            return { data: null, error: uniqueErr };
          }
          table.push(row);
          saved.push({ ...row });
        }
      }

      if (wantSingle) {
        return { data: saved[0] ?? null, error: saved[0] ? null : { message: 'Upsert failed' } };
      }
      return { data: saved, error: null };
    }

    if (op === 'update') {
      const updates = (payload ?? {}) as Row;
      const now = new Date().toISOString();
      const updatedRows: Row[] = [];

      for (let i = 0; i < table.length; i++) {
        if (filters.every((fn) => fn(table[i]))) {
          const candidate: Row = {
            ...table[i],
            ...updates,
          };
          if (
            tableName === 'profiles' ||
            tableName === 'assets' ||
            tableName === 'incidents' ||
            tableName === 'vulnerabilities'
          ) {
            candidate.updated_at = now;
          }
          table[i] = candidate;
          updatedRows.push({ ...candidate });
        }
      }

      if (wantSingle) {
        if (updatedRows.length === 0) {
          return { data: null, error: { message: 'Row not found' } };
        }
        return { data: updatedRows[0], error: null };
      }
      return { data: updatedRows, error: null };
    }

    if (op === 'delete') {
      const remaining: Row[] = [];
      const deleted: Row[] = [];
      for (const row of table) {
        if (filters.every((fn) => fn(row))) {
          deleted.push(row);
        } else {
          remaining.push(row);
        }
      }
      store.tables[tableName] = remaining;
      return { data: deleted, error: null };
    }

    return { data: null, error: null };
  }

  const builder = {
    select(_cols?: string, opts?: { count?: 'exact' }) {
      if (opts?.count === 'exact') {
        wantCount = true;
      }
      return builder;
    },
    insert(data: Row | Row[]) {
      op = 'insert';
      payload = data;
      return builder;
    },
    update(data: Row) {
      op = 'update';
      payload = data;
      return builder;
    },
    upsert(data: Row | Row[], opts?: { onConflict?: string }) {
      op = 'upsert';
      payload = data;
      if (opts?.onConflict) onConflictCol = opts.onConflict;
      return builder;
    },
    delete() {
      op = 'delete';
      return builder;
    },
    eq(col: string, val: unknown) {
      filters.push((r) => r[col] === val);
      return builder;
    },
    neq(col: string, val: unknown) {
      filters.push((r) => r[col] !== val);
      return builder;
    },
    in(col: string, vals: unknown[]) {
      filters.push((r) => vals.includes(r[col]));
      return builder;
    },
    ilike(col: string, pattern: string) {
      filters.push((r) => matchIlike(r[col], pattern));
      return builder;
    },
    gte(col: string, val: unknown) {
      filters.push((r) => {
        const rv = r[col];
        if (rv === null || rv === undefined) return false;
        return String(rv) >= String(val);
      });
      return builder;
    },
    lte(col: string, val: unknown) {
      filters.push((r) => {
        const rv = r[col];
        if (rv === null || rv === undefined) return false;
        return String(rv) <= String(val);
      });
      return builder;
    },
    or(expr: string) {
      const clauses = splitTopLevelCommas(expr);
      filters.push((r) => clauses.some((c) => evaluateOrClause(r, c)));
      return builder;
    },
    order(col: string, opts?: { ascending?: boolean }) {
      orderByCol = col;
      orderAsc = opts?.ascending !== false;
      return builder;
    },
    range(from: number, to: number) {
      rangeStart = from;
      rangeEnd = to;
      return builder;
    },
    limit(n: number) {
      limitCount = n;
      return builder;
    },
    single() {
      wantSingle = true;
      return execute();
    },
    then(
      onFulfilled?: (val: { data: unknown; error: { code?: string; message: string } | null; count?: number }) => unknown,
      onRejected?: (err: unknown) => unknown,
    ) {
      return execute().then(onFulfilled, onRejected);
    },
  };

  return builder;
}

function issueSessionForUser(user: AuthUserRecord) {
  const access_token = `mock-access-${crypto.randomUUID()}`;
  const refresh_token = `mock-refresh-${crypto.randomUUID()}`;
  store.activeAccessTokens.set(access_token, user.id);
  store.activeRefreshTokens.set(refresh_token, user.id);
  return {
    access_token,
    refresh_token,
    expires_in: 3600,
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    token_type: 'bearer',
  };
}

function createMockClient(boundToken?: string): SupabaseClient {
  const mock = {
    auth: {
      async getUser(token?: string) {
        const tok = token ?? boundToken;
        if (!tok) {
          return { data: { user: null }, error: { message: 'Missing token' } };
        }
        const uid = store.activeAccessTokens.get(tok);
        if (!uid) {
          return { data: { user: null }, error: { message: 'Invalid or expired token' } };
        }
        const user = store.authUsers.get(uid);
        if (!user || user.banned) {
          return { data: { user: null }, error: { message: 'User not found or banned' } };
        }
        return { data: { user: { id: user.id, email: user.email } }, error: null };
      },
      async signInWithPassword({ email, password }: { email: string; password: string }) {
        const normalized = email.trim().toLowerCase();
        const user = Array.from(store.authUsers.values()).find((u) => u.email === normalized);
        if (!user || user.password !== password) {
          return { data: { user: null, session: null }, error: { message: 'Invalid login credentials' } };
        }
        const session = issueSessionForUser(user);
        return {
          data: {
            user: { id: user.id, email: user.email },
            session,
          },
          error: null,
        };
      },
      async signUp({
        email,
        password,
        options,
      }: {
        email: string;
        password: string;
        options?: { data?: { full_name?: string; department?: string } };
      }) {
        const normalized = email.trim().toLowerCase();
        const existing = Array.from(store.authUsers.values()).find((u) => u.email === normalized);
        if (existing) {
          return { data: { user: null, session: null }, error: { message: 'User already registered' } };
        }
        const id = crypto.randomUUID();
        const userRecord: AuthUserRecord = {
          id,
          email: normalized,
          password,
          banned: false,
        };
        store.authUsers.set(id, userRecord);

        const now = new Date().toISOString();
        const fullName = options?.data?.full_name?.trim() || normalized.split('@')[0];
        const department = options?.data?.department?.trim() || 'General';
        store.tables.profiles.push({
          id,
          email: normalized,
          full_name: fullName,
          role: 'Employee',
          department,
          status: 'Active',
          mfa_enabled: false,
          last_active_at: now,
          created_at: now,
          updated_at: now,
        });

        const session = issueSessionForUser(userRecord);
        return {
          data: {
            user: { id, email: normalized, identities: [{ id }] },
            session,
          },
          error: null,
        };
      },
      async refreshSession({ refresh_token }: { refresh_token: string }) {
        const uid = store.activeRefreshTokens.get(refresh_token);
        if (!uid) {
          return { data: { user: null, session: null }, error: { message: 'Invalid refresh token' } };
        }
        const user = store.authUsers.get(uid);
        if (!user || user.banned) {
          return { data: { user: null, session: null }, error: { message: 'Account unavailable' } };
        }
        const session = issueSessionForUser(user);
        return {
          data: {
            user: { id: user.id, email: user.email },
            session,
          },
          error: null,
        };
      },
      async signOut() {
        if (boundToken) {
          store.activeAccessTokens.delete(boundToken);
        }
        return { error: null };
      },
      admin: {
        async signOut(token: string) {
          store.activeAccessTokens.delete(token);
          return { error: null };
        },
        async createUser(attrs: { email: string; password?: string }) {
          const normalized = attrs.email.trim().toLowerCase();
          const exists = Array.from(store.authUsers.values()).some((u) => u.email === normalized);
          if (exists) {
            return { data: { user: null }, error: { message: 'User already registered' } };
          }
          const id = crypto.randomUUID();
          store.authUsers.set(id, {
            id,
            email: normalized,
            password: attrs.password || DEFAULT_DEMO_PASSWORD,
            banned: false,
          });
          return { data: { user: { id, email: normalized } }, error: null };
        },
        async inviteUserByEmail(email: string) {
          const normalized = email.trim().toLowerCase();
          const exists = Array.from(store.authUsers.values()).some((u) => u.email === normalized);
          if (exists) {
            return { data: { user: null }, error: { message: 'User already registered' } };
          }
          const id = crypto.randomUUID();
          store.authUsers.set(id, {
            id,
            email: normalized,
            password: DEFAULT_DEMO_PASSWORD,
            banned: false,
          });
          return { data: { user: { id, email: normalized } }, error: null };
        },
        async updateUserById(uid: string, attrs: { ban_duration?: string }) {
          const user = store.authUsers.get(uid);
          if (user) {
            user.banned = Boolean(attrs.ban_duration && attrs.ban_duration !== 'none');
          }
          return { data: { user: { id: uid } }, error: null };
        },
      },
    },
    from(tableName: string) {
      return createQueryBuilder(tableName);
    },
    async rpc(fnName: string) {
      if (fnName === 'list_employee_reportable_assets') {
        const corp = store.tables.assets
          .filter((a) => a.environment === 'Corporate')
          .map((a) => ({ id: a.id, hostname: a.hostname }));
        return { data: corp, error: null };
      }
      return { data: [], error: null };
    },
  };

  return mock as unknown as SupabaseClient;
}

export const mockSupabaseAdmin = createMockClient();

export function createMockSupabaseAnonClient(): SupabaseClient {
  return createMockClient();
}

export function createMockSupabaseUserClient(accessToken: string): SupabaseClient {
  return createMockClient(accessToken);
}
