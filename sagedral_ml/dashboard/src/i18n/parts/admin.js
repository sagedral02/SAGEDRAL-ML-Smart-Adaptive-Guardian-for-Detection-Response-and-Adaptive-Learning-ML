// Tetun strings for the sec17.F redesign (admin). Merged over the base dictionary in ../index.js.
const STRINGS = {
  // Shared primitives
  table_empty: 'Laiha dadus.',
  filter_clear: 'Hamoos filtru',
  view_chart: 'Grafiku',
  view_table: 'Tabela',

  // Login
  login_hint: 'Uza ita-nia konta operadór.',
  login_cap_detect: 'Deteta atake iha tráfiku rede ho regra, hahalok no ML',
  login_cap_respond: 'Bloke IP atakante automátiku ka manuál',
  login_cap_learn: 'Treina fali modelu ho dadus rede ida-ne’e',

  // Model info
  model_status: 'Estadu modelu',
  model_loaded: 'Ativu',
  model_loaded_synthetic: 'Ativu (sintétiku)',
  model_not_loaded: 'La karrega',
  model_synthetic_title: 'Modelu sintétiku',
  model_two_stage: 'etapa 2',
  model_features: 'Karakterístika',
  model_rows_total: 'Linha treinu',
  model_col_stage: 'Etapa',
  model_col_metric: 'Métrika',
  model_col_value: 'Valór',
  model_col_class: 'Klase',
  model_col_rows: 'Linha',
  model_metrics_hint: 'Kalkula iha dadus validasaun bainhira treina.',
  model_drift_checked: 'Sukat ikus',
  model_drift_limit_marker: 'Limite {limit}',
  model_drift_panel_detected: 'PSI liu limite. Haree esplikasaun iha leten.',
  model_history: 'Treinu ikus',
  model_history_empty: 'Seidauk iha treinu husi painél.',
  model_history_open: 'Loke Dadus treinu',
  model_history_started: 'Hahú',
  model_history_finished: 'Remata',
  model_history_duration: 'Durasaun',
  model_history_datasets: 'Dataset',
  model_history_base_only: 'Dataset baze de’it',
  model_history_reloaded: 'Modelu karrega fali',
  model_train_running: 'Treina daudaun',
  model_train_done: 'Remata',
  model_train_failed: 'Falla',

  // Training data (sec17.J)
  training_drop_title: 'Dada file ZIP mai iha ne’e ka',
  training_drop_browse: 'hili file',
  training_zip_only: 'File ZIP de’it mak simu.',
  training_datasets: 'Dataset upload',
  training_empty_hint: 'Upload ZIP ida ho file CSV atu komesa.',
  training_col_classes: 'Klase',
  training_select_all: 'Hili hotu',
  training_selected_count: '{count} husi {total} hili ona',
  training_per_class_help: 'Entre 1.000 no 1.000.000.',
  training_sources: 'Dadus ba treinu',
  training_job: 'Servisu treinu',
  training_job_running: 'Treina daudaun',
  training_job_done: 'Remata',
  training_job_failed: 'Falla',

  // Users / audit / profile / settings
  users_total: '{total} uzuáriu',
  audit_total: '{total} rejistu',
  profile_edit: 'Edita perfil',
  settings_section_detection_hint: 'Limiar pontuasaun ba alerta no blokeiu',
  settings_section_ips_hint: 'Firewall, liberta automátiku no enderesu protejidu',
  settings_section_capture_hint: 'Interfase no filtru pakote',
};

export default STRINGS;
