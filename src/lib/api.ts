import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import type { Report } from './types';

export function inTauri(): boolean {
	return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function pickDump(): Promise<string | null> {
	return invoke<string | null>('pick_dump');
}

export async function pickDirectory(): Promise<string | null> {
	return invoke<string | null>('pick_symbol_dir');
}

export async function analyzeDump(path: string, symbolDirs: string[]): Promise<Report> {
	return invoke<Report>('analyze_dump', { path, symbolDirs });
}

export async function takeLaunchDump(): Promise<string | null> {
	if (!inTauri()) return null;
	return invoke<string | null>('take_launch_dump');
}

export async function listenForDrops(onDrop: (path: string) => void, onHover: (hovering: boolean) => void) {
	if (!inTauri()) return () => {};
	return getCurrentWebview().onDragDropEvent((event) => {
		const payload = event.payload;
		if (payload.type === 'enter' || payload.type === 'over') onHover(true);
		if (payload.type === 'leave') onHover(false);
		if (payload.type === 'drop') {
			onHover(false);
			const path = payload.paths[0];
			if (path) onDrop(path);
		}
	});
}

export async function saveReport(defaultName: string, contents: string, extension: 'txt' | 'json') {
	if (!inTauri()) {
		download(defaultName, contents, extension === 'json' ? 'application/json' : 'text/plain');
		return;
	}
	const path = await invoke<string | null>('pick_save_path', { defaultName });
	if (path) {
		await invoke('write_text_file', { path, contents });
	}
}

function download(name: string, contents: string, type: string) {
	const blob = new Blob([contents], { type: `${type};charset=utf-8` });
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = name;
	link.click();
	URL.revokeObjectURL(url);
}
