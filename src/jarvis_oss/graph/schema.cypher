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
