ALTER DOMAIN domain_name ADD CONSTRAINT domain_name_ips
  CHECK (VALUE ~ '^(localhost|[^\*]+\.[^\.]+)$'
      OR VALUE ~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
      OR VALUE ~ '^[a-fA-F0-9:]+$'
  );
