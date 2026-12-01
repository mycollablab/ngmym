-- Ids of deleted hosts, certificates and users must never be given out again:
-- analytics rows, certificate directories and audit entries refer to them.
-- SQLite hands out max(id)+1, which reuses the id of a deleted newest row,
-- so the highest id ever deleted is remembered here and new rows go above it.
CREATE TABLE id_floor (
  tbl TEXT PRIMARY KEY,
  id  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER proxy_hosts_id_floor AFTER DELETE ON proxy_hosts BEGIN
  INSERT INTO id_floor (tbl, id) VALUES ('proxy_hosts', OLD.id)
    ON CONFLICT (tbl) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER certificates_id_floor AFTER DELETE ON certificates BEGIN
  INSERT INTO id_floor (tbl, id) VALUES ('certificates', OLD.id)
    ON CONFLICT (tbl) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER users_id_floor AFTER DELETE ON users BEGIN
  INSERT INTO id_floor (tbl, id) VALUES ('users', OLD.id)
    ON CONFLICT (tbl) DO UPDATE SET id = max(id, excluded.id);
END;
