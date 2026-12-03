import { useEffect, useState } from 'react';
import { getConfig } from '../../api/client';

// Defaults mirror core/runtime.py / detection/decision_engine.py so the
// storyline still renders when /config is unreachable.
export const DECISION_DEFAULTS = {
  alertThreshold: 0.5,
  blockThreshold: 0.7,
  weightSignature: 0.4,
  weightMl: 0.6,
  anomalyThreshold: 0.7,
};

const num = (value, fallback) => {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
};

let cache = null;
let cachedAt = 0;
const TTL_MS = 60_000;

function load() {
  if (cache && Date.now() - cachedAt < TTL_MS) return cache;
  cachedAt = Date.now();
  cache = getConfig()
    .then((config) => ({
      alertThreshold: num(config?.decision?.alert_threshold, DECISION_DEFAULTS.alertThreshold),
      blockThreshold: num(config?.decision?.block_threshold, DECISION_DEFAULTS.blockThreshold),
      weightSignature: num(config?.decision?.weight_signature, DECISION_DEFAULTS.weightSignature),
      weightMl: num(config?.decision?.weight_ml, DECISION_DEFAULTS.weightMl),
      anomalyThreshold: num(config?.ml?.anomaly_threshold, DECISION_DEFAULTS.anomalyThreshold),
    }))
    .catch(() => {
      cache = null;
      return DECISION_DEFAULTS;
    });
  return cache;
}

/** Live decision thresholds and weights (cached for a minute across drawers). */
export function useDecisionConfig(active) {
  const [config, setConfig] = useState(DECISION_DEFAULTS);
  useEffect(() => {
    if (!active) return undefined;
    let alive = true;
    load().then((value) => alive && setConfig(value));
    return () => {
      alive = false;
    };
  }, [active]);
  return config;
}

export default useDecisionConfig;
