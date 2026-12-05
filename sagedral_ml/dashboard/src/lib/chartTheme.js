// Recharts colours for the light/dark theme. Restored from the shipped bundle.
import { useTheme } from '../theme/ThemeContext';

const LIGHT = {
  surface: '#ffffff', grid: '#eceef2', axisInk: '#626877', ink: '#171921', muted: '#626877',
  border: '#e2e4ea', cursor: 'rgba(98,80,214,0.08)', primary: '#2a78d6', secondary: '#1baf7a',
  palette: ['#2a78d6', '#eb6834', '#1baf7a', '#eda100', '#e87ba4', '#008300', '#6250d6', '#e34948'],
  severity: { CRITICAL: '#d03b3b', HIGH: '#ec835a', MEDIUM: '#fab219', LOW: '#787e8e' },
};

const DARK = {
  surface: '#15171e', grid: '#262a36', axisInk: '#969cac', ink: '#e7e9ef', muted: '#969cac',
  border: '#2b2f3c', cursor: 'rgba(164,154,240,0.10)', primary: '#3987e5', secondary: '#199e70',
  palette: ['#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#008300', '#9085e9', '#e66767'],
  severity: { CRITICAL: '#d03b3b', HIGH: '#ec835a', MEDIUM: '#fab219', LOW: '#848a9a' },
};

function build(base) {
  return {
    ...base,
    axis: { stroke: base.axisInk, fontSize: 11, tickLine: false, axisLine: false },
    tooltip: {
      contentStyle: {
        background: base.surface, border: `1px solid ${base.border}`, borderRadius: 6,
        fontSize: 12, color: base.ink, boxShadow: '0 4px 16px rgba(0,0,0,0.12)',
      },
      labelStyle: { color: base.muted },
      itemStyle: { color: base.ink },
    },
  };
}

const THEMES = { light: build(LIGHT), dark: build(DARK) };

export function useChartTheme() {
  const { resolved } = useTheme();
  return THEMES[resolved] || THEMES.light;
}

export default useChartTheme;
