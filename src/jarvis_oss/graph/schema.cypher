// Fragment 1 asset graph — Neo4j 5 Community / Memgraph-compatible (no APOC)

CREATE CONSTRAINT asset_uid IF NOT EXISTS
FOR (a:Asset) REQUIRE a.uid IS UNIQUE;

CREATE CONSTRAINT asset_source_key IF NOT EXISTS
FOR (s:AssetSource) REQUIRE s.key IS UNIQUE;

CREATE CONSTRAINT assertion_uid IF NOT EXISTS
FOR (x:Assertion) REQUIRE x.uid IS UNIQUE;

CREATE CONSTRAINT ip_address_value IF NOT EXISTS
FOR (i:IpAddress) REQUIRE i.value IS UNIQUE;

CREATE CONSTRAINT network_segment_name IF NOT EXISTS
FOR (n:NetworkSegment) REQUIRE n.name IS UNIQUE;

CREATE CONSTRAINT person_key IF NOT EXISTS
FOR (p:Person) REQUIRE p.key IS UNIQUE;

CREATE CONSTRAINT application_key IF NOT EXISTS
FOR (a:Application) REQUIRE a.key IS UNIQUE;

CREATE CONSTRAINT service_key IF NOT EXISTS
FOR (s:Service) REQUIRE s.key IS UNIQUE;

CREATE CONSTRAINT risk_asset_uid IF NOT EXISTS
FOR (r:RiskScore) REQUIRE r.asset_uid IS UNIQUE;

CREATE CONSTRAINT dns_name_value IF NOT EXISTS
FOR (d:DnsName) REQUIRE d.value IS UNIQUE;

CREATE CONSTRAINT risk_signal_uid IF NOT EXISTS
FOR (s:RiskSignal) REQUIRE s.uid IS UNIQUE;

CREATE CONSTRAINT signal_occurrence_uid IF NOT EXISTS
FOR (o:SignalOccurrence) REQUIRE o.uid IS UNIQUE;

CREATE CONSTRAINT sentinel_asset_uid IF NOT EXISTS
FOR (s:SentinelScore) REQUIRE s.asset_uid IS UNIQUE;

CREATE CONSTRAINT applied_record_id IF NOT EXISTS
FOR (r:AppliedRecord) REQUIRE r.id IS UNIQUE;

CREATE CONSTRAINT ingest_checkpoint_key IF NOT EXISTS
FOR (c:IngestCheckpoint) REQUIRE c.key IS UNIQUE;

// Fragment 3 identity graph

CREATE CONSTRAINT account_key IF NOT EXISTS
FOR (a:Account) REQUIRE a.key IS UNIQUE;

CREATE CONSTRAINT directory_key IF NOT EXISTS
FOR (d:Directory) REQUIRE d.key IS UNIQUE;

CREATE CONSTRAINT identity_group_key IF NOT EXISTS
FOR (g:IdentityGroup) REQUIRE g.key IS UNIQUE;

CREATE CONSTRAINT identity_app_key IF NOT EXISTS
FOR (a:IdentityApp) REQUIRE a.key IS UNIQUE;

CREATE CONSTRAINT identity_score_person_key IF NOT EXISTS
FOR (s:IdentityScore) REQUIRE s.person_key IS UNIQUE;

// Fragment 4 device automation

CREATE CONSTRAINT automation_hub_key IF NOT EXISTS
FOR (h:AutomationHub) REQUIRE h.key IS UNIQUE;

CREATE CONSTRAINT entity_key IF NOT EXISTS
FOR (e:Entity) REQUIRE e.key IS UNIQUE;

CREATE CONSTRAINT area_key IF NOT EXISTS
FOR (a:Area) REQUIRE a.key IS UNIQUE;

CREATE CONSTRAINT automation_key IF NOT EXISTS
FOR (a:Automation) REQUIRE a.key IS UNIQUE;

CREATE CONSTRAINT state_change_uid IF NOT EXISTS
FOR (s:StateChange) REQUIRE s.uid IS UNIQUE;

CREATE CONSTRAINT automation_score_asset_uid IF NOT EXISTS
FOR (s:AutomationScore) REQUIRE s.asset_uid IS UNIQUE;
