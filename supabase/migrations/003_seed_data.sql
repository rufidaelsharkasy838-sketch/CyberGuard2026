-- CyberGuard Demonstration Seed Data
-- Run AFTER 001_initial_schema.sql and 002_rls_policies.sql during Phase 2.

INSERT INTO public.assets (hostname, environment, asset_type, owner_team, criticality, ip_address)
VALUES
  ('sso-gateway-eu-01.prod', 'Production', 'Gateway', 'Identity Infrastructure', 'Critical', '10.24.1.10'),
  ('aws-prod-datalake-04', 'Production', 'Cloud Storage', 'Data Engineering', 'Critical', '10.40.8.22'),
  ('mail-relay-02.corp', 'Corporate', 'Server', 'Corporate IT', 'High', '10.18.4.15'),
  ('build-runner-lx-19', 'Staging', 'Server', 'Release Engineering', 'High', '10.42.18.93'),
  ('k8s-stg-worker-07', 'Staging', 'Container Cluster', 'Kubernetes Ops', 'Medium', '10.104.9.211'),
  ('bastion-us-east-02', 'Production', 'Gateway', 'Edge Networking', 'Critical', '10.12.0.5'),
  ('pg-primary-eu-01.prod', 'Production', 'Database', 'Data Engineering', 'Critical', '10.40.2.8')
ON CONFLICT (hostname) DO NOTHING;

INSERT INTO public.vulnerabilities (
  cve, title, severity, cvss, status, affected_package, owner_team, recommendation, source, due_date
)
VALUES
  (
    'CVE-2026-21488',
    'OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read',
    'Critical',
    9.8,
    'In Remediation',
    'openssl 3.2.1 -> 3.2.4',
    'Platform Infrastructure',
    'Upgrade OpenSSL to 3.2.4 across EU and US ingress gateways; maintain virtual WAF inspection rule.',
    'NVD',
    NOW() + INTERVAL '2 days'
  ),
  (
    'CVE-2026-19842',
    'PostgreSQL Logical Replication Role Bypass',
    'Critical',
    9.1,
    'Unpatched',
    'postgresql-server 16.4',
    'Data Engineering',
    'Upgrade primary and replica PostgreSQL clusters to 16.6 during scheduled 02:00 UTC maintenance window.',
    'NVD',
    NOW() + INTERVAL '2 days'
  ),
  (
    'CVE-2026-18410',
    'Nginx HTTP/2 Stream Reset Resource Exhaustion',
    'High',
    8.2,
    'Mitigated',
    'nginx-ingress 1.11.0',
    'Edge Networking',
    'Cap max concurrent streams at 100 per connection and deploy upstream ingress chart 1.11.3.',
    'OSV',
    NOW() + INTERVAL '5 days'
  ),
  (
    'CVE-2026-17205',
    'Node.js Undici Proxy Header Injection',
    'High',
    7.5,
    'In Remediation',
    'undici 6.19.2',
    'Core Backend',
    'Update undici dependency to >= 6.20.1 across backend microservices.',
    'OSV',
    NOW() + INTERVAL '7 days'
  ),
  (
    'CVE-2026-16031',
    'Containerd Shim Directory Traversal on Image Unpack',
    'Medium',
    6.4,
    'Patched',
    'containerd 1.7.21',
    'Kubernetes Ops',
    'Rebuild and rotate worker node AMIs with patched containerd runtime.',
    'Scanner',
    NOW() - INTERVAL '1 day'
  )
ON CONFLICT (cve) DO NOTHING;

-- Map CVEs to organization assets
INSERT INTO public.asset_vulnerabilities (asset_id, vulnerability_id, patch_status)
SELECT a.id, v.id, v.status
FROM public.assets a
JOIN public.vulnerabilities v ON (
  (a.hostname = 'sso-gateway-eu-01.prod' AND v.cve = 'CVE-2026-21488')
  OR (a.hostname = 'bastion-us-east-02' AND v.cve IN ('CVE-2026-21488', 'CVE-2026-18410'))
  OR (a.hostname = 'pg-primary-eu-01.prod' AND v.cve = 'CVE-2026-19842')
  OR (a.hostname = 'k8s-stg-worker-07' AND v.cve = 'CVE-2026-16031')
)
ON CONFLICT (asset_id, vulnerability_id) DO NOTHING;
