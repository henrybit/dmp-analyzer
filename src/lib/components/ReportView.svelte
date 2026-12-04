<script lang="ts">
	import type { Report } from '$lib/types';

	let {
		report,
		onCopy,
		onExportText,
		onExportJson
	}: {
		report: Report;
		onCopy: () => void;
		onExportText: () => void;
		onExportJson: () => void;
	} = $props();

	let tab = $state<'stack' | 'modules' | 'unloaded' | 'system' | 'comment'>('stack');
	let moduleQuery = $state('');
	let moduleFilter = $state<'all' | 'interesting'>('interesting');
	let threadId = $state<number | null>(null);

	$effect(() => {
		threadId = report.crashingThreadId ?? report.threads[0]?.id ?? null;
		moduleFilter = report.dumpKind === 'user-minidump' ? 'all' : 'interesting';
		moduleQuery = '';
		tab = 'stack';
	});

	const thread = $derived(report.threads.find((item) => item.id === threadId) ?? report.threads[0]);
	const modules = $derived(
		report.modules.filter((item) => {
			const query = moduleQuery.trim().toLowerCase();
			const matchesQuery =
				!query || item.name.toLowerCase().includes(query) || item.path.toLowerCase().includes(query);
			const interesting = item.role !== 'microsoft' || item.suspicious;
			return matchesQuery && (moduleFilter === 'all' || interesting);
		})
	);
</script>

{#if report.sample}
	<div class="banner">这是内置示例，用来熟悉报告。打开一个真实的 .dmp 后会替换成分析结果。</div>
{/if}

{#each report.warnings as warning}
	<div class="warn">{warning}</div>
{/each}

<section class="diagnosis {report.summary.confidence}">
	<div>
		<div class="kicker">{report.dumpKindLabel}</div>
		<h2>{report.summary.title}</h2>
		<div class="code mono">{report.summary.code}</div>
		<p class="headline">{report.summary.headline}</p>
	</div>
	<div class="suspect">
		<div class="label">优先查看 · 置信度 {report.summary.confidenceLabel}</div>
		<strong class="mono">
			{report.summary.likelyModule ??
				(report.summary.faultLocation ? '还不知道是哪个驱动' : '没有单一模块')}
		</strong>
		{#if report.summary.faultLocation}
			<div class="mono">{report.summary.faultLocation}</div>
		{/if}
		<div>{report.summary.likelyReason}</div>
		{#if report.summary.likelyModulePath}
			<div class="path">{report.summary.likelyModulePath}</div>
		{/if}
	</div>
</section>

<section class="stats">
	<div class="card">
		<div class="label">文件</div>
		<div class="value">{report.fileName}</div>
		<div class="label">{report.fileSizeLabel}</div>
	</div>
	<div class="card">
		<div class="label">转储时间</div>
		<div class="value">{report.crashTime ?? '转储里没有时间'}</div>
	</div>
	<div class="card">
		<div class="label">系统</div>
		<div class="value">{report.system.os} {report.system.version}</div>
		<div class="label">{report.system.architecture} · {report.system.cpuCount ?? '—'} 逻辑处理器</div>
	</div>
	<div class="card">
		<div class="label">{report.system.processName ? '进程' : '运行时长'}</div>
		<div class="value">{report.system.processName ?? report.system.uptime ?? '—'}</div>
		{#if report.system.processId}
			<div class="label">PID {report.system.processId}</div>
		{/if}
	</div>
</section>

<section class="split">
	<div class="card">
		<h3>这意味着什么</h3>
		<p>{report.crash?.description ?? '转储里没有异常记录。'}</p>
		{#if report.crash}
			<div class="params" style="margin-top: 12px">
				{#each report.crash.parameters as param}
					<div class="param">
						<div>{param.name}</div>
						<div>
							<div class="mono">{param.value}</div>
							<div class="detail">{param.detail}</div>
						</div>
					</div>
				{/each}
			</div>
			{#if report.crash.instruction}
				<p class="mono">出错指令：{report.crash.instruction}</p>
			{/if}
		{/if}
	</div>
	<div class="card">
		<h3>建议先做</h3>
		<ol>
			{#each report.suggestions as item}
				<li>{item}</li>
			{/each}
		</ol>
		<div class="actions" style="margin-top: 12px">
			<button class="ghost" onclick={onCopy}>复制摘要</button>
			<button class="ghost" onclick={onExportText}>导出文本</button>
			<button class="ghost" onclick={onExportJson}>导出 JSON</button>
		</div>
	</div>
</section>

<div class="tabs">
	<button class:on={tab === 'stack'} onclick={() => (tab = 'stack')}>调用栈</button>
	<button class:on={tab === 'modules'} onclick={() => (tab = 'modules')}>模块 {report.modules.length}</button>
	<button class:on={tab === 'unloaded'} onclick={() => (tab = 'unloaded')}>已卸载 {report.unloadedModules.length}</button>
	<button class:on={tab === 'system'} onclick={() => (tab = 'system')}>系统</button>
	<button class:on={tab === 'comment'} onclick={() => (tab = 'comment')}>注释</button>
</div>

{#if tab === 'stack'}
	<div class="card">
		<div class="toolbar">
			{#if report.threads.length > 1}
				<select bind:value={threadId}>
					{#each report.threads as item}
						<option value={item.id}>
							线程 {item.id}{item.crashing ? ' · 崩溃线程' : ''}{item.name ? ` · ${item.name}` : ''}
						</option>
					{/each}
				</select>
			{:else if thread}
				<span class="label">线程 {thread.id}{thread.crashing ? ' · 崩溃线程' : ''}</span>
			{/if}
		</div>
		{#if thread && thread.frames.length}
			<table>
				<thead>
					<tr><th>#</th><th>位置</th><th>地址</th><th>来源</th></tr>
				</thead>
				<tbody>
					{#each thread.frames as frame}
						<tr class:hit={frame.suspicious}>
							<td class="mono">{frame.index}</td>
							<td class="mono">{frame.symbol}</td>
							<td class="mono">{frame.address}</td>
							<td>{frame.trust}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{:else}
			<p class="empty">这个转储里没有可用的调用栈。</p>
		{/if}
	</div>
{:else if tab === 'modules'}
	<div class="card">
		<div class="toolbar">
			<input placeholder="筛选模块名或路径" bind:value={moduleQuery} />
			<button class="ghost" onclick={() => (moduleFilter = moduleFilter === 'all' ? 'interesting' : 'all')}>
				{moduleFilter === 'all' ? '只看非微软模块' : '显示全部'}
			</button>
		</div>
		<table>
			<thead>
				<tr><th>模块</th><th>角色</th><th>版本</th><th>基址</th><th>大小</th></tr>
			</thead>
			<tbody>
				{#each modules as item}
					<tr class:hit={item.suspicious}>
						<td>
							<div>{item.name}</div>
							<div class="label">{item.path}</div>
						</td>
						<td>
							<span class="tag {item.role}">{item.vendor ?? item.roleLabel}</span>
						</td>
						<td>{item.version}</td>
						<td class="mono">{item.base}</td>
						<td>{item.size}</td>
					</tr>
				{:else}
					<tr><td colspan="5" class="empty">没有符合筛选的模块。</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else if tab === 'unloaded'}
	<div class="card">
		{#if report.unloadedModules.length}
			<table>
				<thead><tr><th>模块</th><th>基址</th><th>大小</th></tr></thead>
				<tbody>
					{#each report.unloadedModules as item}
						<tr>
							<td>{item.name}</td>
							<td class="mono">{item.base}</td>
							<td>{item.size}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{:else}
			<p class="empty">没有已卸载模块。驱动卸掉后仍留下的回调，有时会记在这里。</p>
		{/if}
	</div>
{:else if tab === 'system'}
	<div class="card">
		<div class="param"><div>系统</div><div>{report.system.os} {report.system.version}</div></div>
		<div class="param"><div>架构</div><div>{report.system.architecture}</div></div>
		<div class="param"><div>CPU</div><div>{report.system.cpu}</div></div>
		<div class="param"><div>逻辑处理器</div><div>{report.system.cpuCount ?? '—'}</div></div>
		<div class="param"><div>进程</div><div>{report.system.processName ?? '—'}{report.system.processId ? ` · PID ${report.system.processId}` : ''}</div></div>
		<div class="param"><div>运行时长</div><div>{report.system.uptime ?? '—'}</div></div>
		<div class="param"><div>路径</div><div class="mono">{report.filePath}</div></div>
	</div>
{:else}
	<div class="card">
		{#if report.comment}
			<pre class="comment">{report.comment}</pre>
		{:else}
			<p class="empty">转储里没有注释流。</p>
		{/if}
	</div>
{/if}
