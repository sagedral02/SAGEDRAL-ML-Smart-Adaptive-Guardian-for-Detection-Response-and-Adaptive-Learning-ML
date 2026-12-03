// Tetun strings for the sec17.F redesign (alerts). Merged over the base dictionary in ../index.js.
// Rule IDs, protocol and attack-class names stay technical; only descriptions are translated.
const STRINGS = {
  // Alerts page
  al_filter_status: 'Estadu',
  al_filter_action: 'Asaun',
  al_filter_clear: 'Hamos filtru',
  al_empty_filtered: 'Laiha alerta ne’ebé tuir filtru ne’e.',
  al_empty_none: 'Seidauk iha alerta.',
  al_empty_none_hint: 'Alerta foun sei mosu iha ne’e automátiku bainhira sistema deteta ameasa.',
  al_live: 'Diretu',
  al_live_off: 'Laiha ligasaun diretu',
  al_new_arrivals: 'Alerta foun {count} — haree pájina 1',
  al_new: 'Foun',
  al_col_flow: 'Orijen → destinu',
  al_rules_count: 'regra {count}',

  // Drawer
  al_drawer_label: 'Detallu alerta {id}',
  al_detected_at: 'Deteta iha',
  al_story_title: 'Storyline',

  // Step 1 - flow
  al_step_flow: 'Fluxu observadu',
  al_flow_packets: 'Pakote',
  al_flow_packets_split: '{fwd} ba / {bwd} fila',
  al_flow_bytes_split: '{fwd} ba / {bwd} fila',
  al_flow_rate: 'Razaun',
  al_flow_flags: 'Flag TCP',
  al_flow_vector_missing: 'Alerta ida-ne’e laiha detallu pakote ne’ebé rai iha baze dadus.',

  // Step 2 - detection layers
  al_step_detection: 'Lapis deteksaun',
  al_layer_sig: 'Assinatura fluxu',
  al_layer_l7: 'Inspesaun payload L7',
  al_layer_beh: 'Hahalok (janela 60s)',
  al_layer_ml: 'Modelu ML',
  al_layer_other: 'Regra kustomizadu',
  al_layer_none: 'Laiha regra ida mak hanesan.',
  al_layer_none_hint: 'Alerta ne’e mai husi ML ka limite koneksaun.',
  al_l7_note: 'Hetan iha payload HTTP (testu klaru) ne’ebé kliente haruka.',
  al_ml_score: 'Pontuasaun anomalia',
  al_ml_threshold: 'Limite anomalia',
  al_ml_above: 'Liu limite',
  al_ml_below: 'Okos limite',
  al_ml_class: 'Klase ML',
  al_ml_confidence: 'Konfiansa',
  al_ml_model: 'Versaun modelu',
  al_ml_skipped: 'ML la avalia fluxu ne’e (pakote ki’ik liu).',

  // Step 3 - decision
  al_step_decision: 'Desizaun',
  al_decision_formula: 'Finál = {ws} × assinatura + {wm} × ML',
  al_threshold_alert: 'Alerta',
  al_threshold_block: 'Bloke',
  al_decision_class: 'Klasifikasaun finál',
  al_decision_sig_score: 'Skór assinatura',
  al_decision_ml_score: 'Skór ML',
  al_decision_behavioral: 'Korelasaun komportamentu',
  al_decision_block_zone: 'Pontuasaun iha zona bloke.',
  al_decision_alert_zone: 'Pontuasaun iha zona alerta.',
  al_decision_below: 'Pontuasaun okos limite alerta (regra ka limite koneksaun mak hamosu alerta).',
  al_decision_not_blocked: 'La blokeia maske iha zona bloke: IP protejidu/lista branka, ka presiza korroborasaun husi ML ka hahalok.',

  // Step 4 - response
  al_step_response: 'Resposta',
  al_resp_blocked: 'Sistema bloke IP orijen {ip}.',
  al_resp_alerted: 'Alerta de’it — tráfiku la blokeadu.',
  al_block_record: 'Rejistu bloke',
  al_block_active: 'Ativu',
  al_block_released: 'Libertadu',
  al_block_since: 'Bloke iha',
  al_block_until: 'Liberta automátiku',
  al_block_permanent: 'Permanente',
  al_block_by: 'Husi',
  al_block_reason: 'Razaun',
  al_closed_at: 'Taka iha',
  al_unblock_ip: 'Liberta IP orijen',

  // Signature rules (detection/rules/default_rules.py)
  'rule_SIG-001': 'SYN flood (fluxu ida)',
  'rule_SIG-002': 'Scan portu (SYN)',
  'rule_SIG-003': 'ICMP flood',
  'rule_SIG-004': 'Transferénsia sai boot',
  'rule_SIG-005': 'Brute force SSH',
  'rule_SIG-006': 'Brute force RDP',
  'rule_SIG-007': 'UDP flood',

  // L7 payload rules (detection/payload_inspector.py)
  'rule_L7-SQLI-001': 'SQL injection: UNION SELECT',
  'rule_L7-SQLI-002': 'SQL injection: tautolojia (OR 1=1)',
  'rule_L7-SQLI-003': 'SQL injection: query tempu / stacked',
  'rule_L7-SQLI-004': 'SQL injection: buka eskema / komentáriu',
  'rule_L7-XSS-001': 'Cross-site scripting (XSS)',
  'rule_L7-TRAV-001': 'Path traversal / lee file lokál',
  'rule_L7-CMDI-001': 'Injesaun komandu',
  'rule_L7-LOG4J-001': 'Log4Shell (JNDI lookup)',

  // Behaviour rules (detection/behavior.py)
  'rule_BEH-001': 'Scan portu husi orijen ida',
  'rule_BEH-001b': 'Scan portu distribuidu ba destinu ida',
  'rule_BEH-002': 'SYN flood husi orijen ida',
  'rule_BEH-003': 'Brute force husi orijen ida',
  'rule_BEH-003b': 'Brute force distribuidu ba servisu ida',
  'rule_BEH-004': 'Flood jerál husi orijen ida',
  'rule_BEH-005': 'SYN flood ba destinu ida',
  'rule_BEH-005b': 'Flood volume ba destinu ida',
};

export default STRINGS;
