<script lang="ts">
	import ReportView from '$lib/components/ReportView.svelte';
	import { analyzeDump, inTauri, listenForDrops, pickDirectory, pickDump, saveReport, takeLaunchDump } from '$lib/api';
	import { reportText, safeFileStem, summaryText } from '$lib/formatReport';
	import { sampleReport } from '$lib/sample';
	import { loadHistory, loadSymbolDirs, saveHistory, saveSymbolDirs } from '$lib/storage';
	import type { HistoryEntry, Report } from '$lib/types';
	import { onMount } from 'svelte';

	let report = $state<Report | null>(null);
	let history = $state<HistoryEntry[]>([]);
	let symbolDirs = $state<string[]>([]);
	let pathInput = $state('');
	let loading = $state(false);
	let error = $state('');
	let hovering = $state(false);
	let toast = $state('');
	let activeId = $state('');
	let desktop = $state(false);

	onMount(() => {
		desktop = inTauri();
		history = loadHistory();
		symbolDirs = loadSymbolDirs();
		const stop = listenForDrops(
			(path) => {
				pathInput = path;
				void run(path);
			},
			(value) => (hovering = value)
		);
		void takeLaunchDump().then((path) => {
			if (path) {
				pathInput = path;
				void run(path);
			}
		});
		return () => {
			void stop.then((unlisten) => unlisten());
		};
	});

	async function chooseFile() {
		error = '';
		try {
			const path = await pickDump();
			if (!path) return;
			pathInput = path;
			await run(path);
		} catch (err) {
			error = err instanceof Error ? err.message : String(err);
		}
	}

	async function run(path: string) {
		const target = path.trim();
		if (!target) return;
		if (!desktop) {
			error = '浏览器预览不能读取本机转储。请用桌面窗口打开，或先看示例报告。';
			return;
		}
		loading = true;
		error = '';
		try {
			const next = await analyzeDump(target, symbolDirs);
			show(next);
		} catch (err) {
			error = err instanceof Error ? err.message : String(err);
		} finally {
			loading = false;
		}
	}

	function show(next: Report) {
		report = next;
		if (next.sample) {
			activeId = 'sample';
			return;
		}
		const entry: HistoryEntry = {
			id: `${Date.now()}`,
			filePath: next.filePath,
			fileName: next.fileName,
			analyzedAt: next.generatedAt,
			title: next.summary.title,
			code: next.summary.code,
			likelyModule: next.summary.likelyModule,
			dumpKindLabel: next.dumpKindLabel,
			report: next
		};
		activeId = entry.id;
		history = [entry, ...history.filter((item) => item.filePath !== entry.filePath)].slice(0, 12);
		saveHistory(history);
	}

	function openHistory(entry: HistoryEntry) {
		activeId = entry.id;
		report = entry.report;
		pathInput = entry.filePath;
		error = '';
	}

	async function addSymbolDir() {
		const dir = await pickDirectory();
		if (!dir || symbolDirs.includes(dir)) return;
		symbolDirs = [...symbolDirs, dir];
		saveSymbolDirs(symbolDirs);
	}

	function removeSymbolDir(dir: string) {
		symbolDirs = symbolDirs.filter((item) => item !== dir);
		saveSymbolDirs(symbolDirs);
	}

	async function copySummary() {
		if (!report) return;
		await navigator.clipboard.writeText(summaryText(report));
		toast = '已复制摘要';
		setTimeout(() => (toast = ''), 1600);
	}

	async function exportText() {
		if (!report) return;
		await saveReport(`${safeFileStem(report.fileName)}-report.txt`, reportText(report), 'txt');
	}

	async function exportJson() {
		if (!report) return;
		await saveReport(
			`${safeFileStem(report.fileName)}-report.json`,
			JSON.stringify(report, null, 2),
			'json'
		);
	}
</script>

<div class="app">
	<aside class="sidebar">
		<div class="brand">
			<strong>DMP Analyzer</strong>
			<span>蓝屏和应用崩溃转储</span>
		</div>
		<div class="side-block">
			<h2>最近分析</h2>
			<div class="history">
				{#if history.length === 0}
					<span class="label">还没有记录</span>
				{/if}
				{#each history as entry}
					<button class:active={entry.id === activeId} onclick={() => openHistory(entry)}>
						<span class="name">{entry.title}</span>
						<span class="meta">{entry.fileName} · {entry.likelyModule ?? entry.dumpKindLabel}</span>
					</button>
				{/each}
			</div>
		</div>
		<div class="side-block">
			<h2>符号目录</h2>
			<p class="label">可选。放入 Breakpad .sym 后，调用栈会显示函数名。不配置时显示模块加偏移。</p>
			<div class="symbol-list">
				{#each symbolDirs as dir}
					<div class="symbol-row">
						<span title={dir}>{dir}</span>
						<button class="texty" onclick={() => removeSymbolDir(dir)}>移除</button>
					</div>
				{/each}
			</div>
			<button class="ghost" onclick={addSymbolDir} disabled={!desktop}>添加目录</button>
		</div>
	</aside>

	<main class="main">
		<div class="topbar">
			<div>
				<h1>定位崩溃</h1>
				<p>选择 .dmp 后自动读出停止码、可疑驱动和调用栈。</p>
			</div>
			<div class="actions">
				<button class="ghost" onclick={() => show(sampleReport)}>查看示例</button>
				<button class="primary" onclick={chooseFile} disabled={loading || !desktop}>
					{loading ? '正在分析…' : '打开转储'}
				</button>
			</div>
		</div>

		<form
			class="path-row"
			onsubmit={(event) => {
				event.preventDefault();
				void run(pathInput);
			}}
		>
			<input
				bind:value={pathInput}
				placeholder={desktop ? '或粘贴转储完整路径，例如 C:\\Windows\\Minidump\\xxx.dmp' : '桌面窗口里可以粘贴转储路径'}
				disabled={!desktop || loading}
			/>
			<button class="ghost" type="submit" disabled={loading || !desktop}>分析</button>
		</form>

		{#if error}
			<div class="warn">{error}</div>
		{/if}

		{#if loading}
			<section class="drop">
				<div>
					<h2>正在分析</h2>
					<p>读取转储头、模块列表，并展开崩溃线程的调用栈。</p>
				</div>
			</section>
		{:else if report}
			<ReportView {report} onCopy={copySummary} onExportText={exportText} onExportJson={exportJson} />
		{:else}
			<section class="drop" class:hot={hovering}>
				<div>
					<h2>把转储拖到这里</h2>
					<p>
						支持蓝屏小内存转储、内核内存转储，以及应用崩溃 minidump。小内存转储一般在
						C:\Windows\Minidump。
					</p>
					{#if !desktop}
						<p>当前是浏览器预览，可以先看示例报告。</p>
					{/if}
				</div>
			</section>
		{/if}
	</main>
</div>

{#if toast}
	<div class="toast">{toast}</div>
{/if}
