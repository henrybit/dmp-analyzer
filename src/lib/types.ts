export type Confidence = 'high' | 'medium' | 'low' | 'none';
export type DumpKind = 'kernel-minidump' | 'kernel-dump' | 'user-minidump';

export interface Parameter {
	name: string;
	value: string;
	detail: string;
}

export interface Summary {
	title: string;
	code: string;
	headline: string;
	likelyModule: string | null;
	likelyModulePath: string | null;
	likelyReason: string;
	confidence: Confidence;
	confidenceLabel: string;
	faultLocation: string | null;
}

export interface Crash {
	code: number;
	codeHex: string;
	name: string;
	description: string;
	parameters: Parameter[];
	exceptionAddress: string | null;
	instruction: string | null;
}

export interface SystemInfo {
	os: string;
	version: string;
	architecture: string;
	cpu: string;
	cpuCount: number | null;
	processId: number | null;
	processName: string | null;
	uptime: string | null;
}

export interface Frame {
	index: number;
	address: string;
	symbol: string;
	module: string | null;
	trust: string;
	suspicious: boolean;
}

export interface ThreadInfo {
	id: number;
	name: string | null;
	crashing: boolean;
	frames: Frame[];
}

export interface ModuleInfo {
	name: string;
	path: string;
	base: string;
	end: string;
	size: string;
	version: string;
	timestamp: string;
	role: 'microsoft' | 'third-party' | 'application' | 'unknown';
	roleLabel: string;
	vendor: string | null;
	suspicious: boolean;
}

export interface UnloadedModule {
	name: string;
	base: string;
	size: string;
}

export interface Report {
	fileName: string;
	filePath: string;
	fileSize: number;
	fileSizeLabel: string;
	format: string;
	dumpKind: DumpKind;
	dumpKindLabel: string;
	generatedAt: string;
	crashTime: string | null;
	summary: Summary;
	crash: Crash | null;
	suggestions: string[];
	system: SystemInfo;
	threads: ThreadInfo[];
	crashingThreadId: number | null;
	modules: ModuleInfo[];
	unloadedModules: UnloadedModule[];
	comment: string | null;
	warnings: string[];
	sample: boolean;
}

export interface HistoryEntry {
	id: string;
	filePath: string;
	fileName: string;
	analyzedAt: string;
	title: string;
	code: string;
	likelyModule: string | null;
	dumpKindLabel: string;
	report: Report;
}
