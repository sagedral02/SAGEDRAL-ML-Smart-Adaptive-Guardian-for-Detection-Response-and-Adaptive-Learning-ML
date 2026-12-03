// Tetun strings for the sec17.F redesign (response). Merged over the base dictionary in ../index.js.
const STRINGS = {
  // Blocked IPs KPI row
  blocked_kpi_active: 'Blokeiu ativu',
  blocked_kpi_auto: 'Blokeiu otomátiku',
  blocked_kpi_auto_hint: 'Husi detesaun sistema',
  blocked_kpi_manual: 'Blokeiu manuál',
  blocked_kpi_manual_hint: 'Husi operadór',
  blocked_kpi_expiring: 'Liberta iha oras 1',
  blocked_kpi_history: '{count} iha istória',

  // Columns and cells
  col_block_source: 'Fonte',
  col_block_remaining: 'Tempu restu',
  col_block_duration: 'Durasaun',
  block_source_auto: 'Otomátiku',
  block_source_auto_hint: 'Sistema bloke tanba alerta ho asaun BLOCK',
  block_source_manual: 'Manuál',
  reason_auto_detected: 'Deteta husi sistema',
  remaining_due: 'Liberta daudaun',
  blocked_view_alerts: 'Haree alerta husi IP ne’e',
  blocked_showing: '{shown} husi {total}',
  blocked_no_match: 'Laiha rezultadu ba buka ne’e.',
  blocked_empty_history: 'Haree istória ({count} blokeiu remata ona)',

  // History (sec17.C)
  history_released_auto: 'Liberta automátiku',
  history_released_manual: 'Liberta manuál',
  history_time_unknown: 'Manuál',
  history_manual_time_hint: 'Operadór liberta molok tempu planu; oras loos la rejista.',

  // Whitelist
  whitelist_kind_config: 'Konfigurasaun',
  whitelist_kind_manual: 'Manuál',
};

export default STRINGS;
