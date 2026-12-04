import type { Report } from './types';

export function summaryText(report: Report): string {
	const suspect = report.summary.likelyModule ?? '没有指向单一模块';
	return [
		`${report.summary.title} ${report.summary.code}`,
		report.summary.headline,
		`优先查看：${suspect}`,
		report.summary.faultLocation ? `出错位置：${report.summary.faultLocation}` : '',
		report.summary.likelyReason
	]
		.filter(Boolean)
		.join('\n');
}

export function reportText(report: Report): string {
	const lines = [
		'DMP Analyzer 报告',
		`文件：${report.filePath}`,
		`大小：${report.fileSizeLabel}`,
		`类型：${report.dumpKindLabel}`,
		`分析时间：${report.generatedAt}`,
		report.crashTime ? `转储时间：${report.crashTime}` : '',
		'',
		`${report.summary.title}  ${report.summary.code}`,
		report.summary.headline,
		`优先查看：${report.summary.likelyModule ?? '没有'}`,
		report.summary.likelyModulePath ? `路径：${report.summary.likelyModulePath}` : '',
		`判断：${report.summary.likelyReason}`,
		`置信度：${report.summary.confidenceLabel}`,
		report.summary.faultLocation ? `出错位置：${report.summary.faultLocation}` : '',
		'',
		'说明',
		report.crash?.description ?? '没有异常记录',
		'',
		'建议'
	];
	for (const item of report.suggestions) lines.push(`- ${item}`);
	if (report.crash) {
		lines.push('', '参数');
		for (const param of report.crash.parameters) {
			lines.push(`- ${param.name}: ${param.value}`);
			lines.push(`  ${param.detail}`);
		}
		if (report.crash.instruction) lines.push('', `出错指令：${report.crash.instruction}`);
	}
	const thread = report.threads.find((item) => item.crashing) ?? report.threads[0];
	if (thread) {
		lines.push('', `调用栈  线程 ${thread.id}`);
		for (const frame of thread.frames) {
			lines.push(`#${frame.index}  ${frame.symbol}  ${frame.address}  ${frame.trust}`);
		}
	}
	lines.push('', '系统');
	lines.push(`${report.system.os} ${report.system.version}  ${report.system.architecture}`);
	if (report.system.processName) lines.push(`进程：${report.system.processName}`);
	if (report.comment) lines.push('', '注释', report.comment);
	if (report.warnings.length) {
		lines.push('', '限制');
		for (const warning of report.warnings) lines.push(`- ${warning}`);
	}
	return lines.filter((line) => line !== undefined).join('\n');
}

export function safeFileStem(name: string): string {
	const stem = name.replace(/\.[^.]+$/, '') || 'dump';
	return stem.replace(/[^\w.-]+/g, '_');
}
