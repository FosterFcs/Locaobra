-- Observação da Ordem de Serviço (dez/2026): campo próprio, separado da observação do contrato.
-- O app manda no marcador [[SO:{s,o}]] ou [[LO:{...,s,o}]]; estes gatilhos só leem a chave "o".
-- Já aplicada no locaobra-db em 22/12/2026.
ALTER TABLE locacoes ADD COLUMN obs_os TEXT;
CREATE TRIGGER lo_os_so_ins AFTER INSERT ON locacoes
WHEN instr(NEW.observacoes, '[[SO:') > 0
BEGIN
  UPDATE locacoes SET obs_os = NULLIF(json_extract(substr(NEW.observacoes, instr(NEW.observacoes,'[[SO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[SO:') - 6), '$.o'), '')
  WHERE id = NEW.id AND json_type(substr(NEW.observacoes, instr(NEW.observacoes,'[[SO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[SO:') - 6), '$.o') IS NOT NULL;
END;
CREATE TRIGGER lo_os_so_upd AFTER UPDATE OF observacoes ON locacoes
WHEN instr(NEW.observacoes, '[[SO:') > 0
BEGIN
  UPDATE locacoes SET obs_os = NULLIF(json_extract(substr(NEW.observacoes, instr(NEW.observacoes,'[[SO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[SO:') - 6), '$.o'), '')
  WHERE id = NEW.id AND json_type(substr(NEW.observacoes, instr(NEW.observacoes,'[[SO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[SO:') - 6), '$.o') IS NOT NULL;
END;
CREATE TRIGGER lo_os_lo_ins AFTER INSERT ON locacoes
WHEN instr(NEW.observacoes, '[[LO:') > 0
BEGIN
  UPDATE locacoes SET obs_os = NULLIF(json_extract(substr(NEW.observacoes, instr(NEW.observacoes,'[[LO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[LO:') - 6), '$.o'), '')
  WHERE id = NEW.id AND json_type(substr(NEW.observacoes, instr(NEW.observacoes,'[[LO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[LO:') - 6), '$.o') IS NOT NULL;
END;
CREATE TRIGGER lo_os_lo_upd AFTER UPDATE OF observacoes ON locacoes
WHEN instr(NEW.observacoes, '[[LO:') > 0
BEGIN
  UPDATE locacoes SET obs_os = NULLIF(json_extract(substr(NEW.observacoes, instr(NEW.observacoes,'[[LO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[LO:') - 6), '$.o'), '')
  WHERE id = NEW.id AND json_type(substr(NEW.observacoes, instr(NEW.observacoes,'[[LO:') + 5, length(NEW.observacoes) - instr(NEW.observacoes,'[[LO:') - 6), '$.o') IS NOT NULL;
END;
