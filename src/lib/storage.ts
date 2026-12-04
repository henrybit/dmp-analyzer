import type { HistoryEntry } from './types';

const HISTORY_KEY = 'dmp-analyzer.history.v1';
const SYMBOL_KEY = 'dmp-analyzer.symbols.v1';

export function loadHistory(): HistoryEntry[] {
	return read(HISTORY_KEY, []);
}

export function saveHistory(entries: HistoryEntry[]) {
	write(HISTORY_KEY, entries.slice(0, 12));
}

export function loadSymbolDirs(): string[] {
	return read(SYMBOL_KEY, []);
}

export function saveSymbolDirs(dirs: string[]) {
	write(SYMBOL_KEY, dirs);
}

function read<T>(key: string, fallback: T): T {
	try {
		const raw = localStorage.getItem(key);
		return raw ? (JSON.parse(raw) as T) : fallback;
	} catch {
		return fallback;
	}
}

function write(key: string, value: unknown) {
	localStorage.setItem(key, JSON.stringify(value));
}
