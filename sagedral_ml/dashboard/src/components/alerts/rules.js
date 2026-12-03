// Detection-layer classification of the rule IDs the pipeline merges into
// `signature_matched` (core/pipeline.py):
//   SIG-xxx  flow signatures      detection/rules/default_rules.py
//   L7-xxx   HTTP payload rules   detection/payload_inspector.py (F-016/F-018)
//   BEH-xxx  behaviour, 60s win   detection/behavior.py
// Anything else is a custom rule from signature.custom_rules_dir.

export const LAYERS = ['sig', 'l7', 'beh', 'other'];

export function ruleLayer(id) {
  const rule = String(id || '').toUpperCase();
  if (rule.startsWith('L7-')) return 'l7';
  if (rule.startsWith('BEH-')) return 'beh';
  if (rule.startsWith('SIG-')) return 'sig';
  return 'other';
}

/** Translated description of a rule, or null when the ID is unknown (custom rule). */
export function ruleLabel(T, id) {
  return T[`rule_${id}`] || null;
}

/** { sig: [...], l7: [...], beh: [...], other: [...] } */
export function groupRules(rules) {
  const groups = { sig: [], l7: [], beh: [], other: [] };
  (Array.isArray(rules) ? rules : []).forEach((id) => groups[ruleLayer(id)].push(id));
  return groups;
}

export const hasL7 = (rules) => (Array.isArray(rules) ? rules : []).some((id) => ruleLayer(id) === 'l7');
