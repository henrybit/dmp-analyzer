import type { Report } from './types';

export const sampleReport: Report = {
	fileName: '061822-12345-01.dmp',
	filePath: 'C:\\Windows\\Minidump\\061822-12345-01.dmp',
	fileSize: 2_450_000,
	fileSizeLabel: '2.3 MB',
	format: 'minidump',
	dumpKind: 'kernel-minidump',
	dumpKindLabel: '蓝屏小内存转储',
	generatedAt: '2026-11-22 19:40:00',
	crashTime: '2026-06-18 03:12:44',
	summary: {
		title: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL',
		code: '0x000000D1',
		headline: '某个驱动在 DISPATCH_LEVEL 或更高 IRQL 上访问了可分页或无效内存。',
		likelyModule: 'nvlddmkm.sys',
		likelyModulePath: 'C:\\Windows\\System32\\DriverStore\\FileRepository\\nvmdi.inf_amd64\\nvlddmkm.sys',
		likelyReason: '出错地址落在这个模块内部。',
		confidence: 'high',
		confidenceLabel: '高',
		faultLocation: 'nvlddmkm.sys+0x1A2B30'
	},
	crash: {
		code: 0xd1,
		codeHex: '0x000000D1',
		name: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL',
		description: '参数 4 是发出这次访问的指令地址。它落在哪个驱动里，就优先查哪个驱动。',
		parameters: [
			{ name: '被访问的地址', value: '0x0000000000000010', detail: '驱动试图访问的内存。' },
			{ name: '当时的 IRQL', value: '0x2', detail: 'DISPATCH_LEVEL（2）' },
			{ name: '访问类型', value: '0x1', detail: '写入' },
			{
				name: '出错指令',
				value: '0xFFFFF8012A1A2B30  nvlddmkm.sys+0x1A2B30',
				detail: '这条指令所在的模块就是第一嫌疑。'
			}
		],
		exceptionAddress: '0xFFFFF8012A1A2B30',
		instruction: null
	},
	suggestions: [
		'优先处理 nvlddmkm.sys（NVIDIA 显卡驱动）。安装厂商稳定版，或撤掉最近一次驱动更新后再观察是否还蓝屏。',
		'更新或回滚出错指令所在的驱动。',
		'如果该驱动属于安全软件、输入法、超频或虚拟化工具，先卸载再复现。'
	],
	system: {
		os: 'Windows',
		version: '10.0.22631.3880',
		architecture: 'x64',
		cpu: 'Intel64 Family 6 Model 183',
		cpuCount: 16,
		processId: null,
		processName: null,
		uptime: '6 小时 12 分'
	},
	threads: [
		{
			id: 0,
			name: null,
			crashing: true,
			frames: [
				{
					index: 0,
					address: '0xFFFFF8012A1A2B30',
					symbol: 'nvlddmkm.sys+0x1A2B30',
					module: 'nvlddmkm.sys',
					trust: '异常现场',
					suspicious: true
				},
				{
					index: 1,
					address: '0xFFFFF8012A0C1100',
					symbol: 'nvlddmkm.sys+0xC1100',
					module: 'nvlddmkm.sys',
					trust: '栈扫描',
					suspicious: true
				},
				{
					index: 2,
					address: '0xFFFFF8001B334420',
					symbol: 'ntoskrnl.exe+0x334420',
					module: 'ntoskrnl.exe',
					trust: '栈扫描',
					suspicious: false
				}
			]
		}
	],
	crashingThreadId: 0,
	modules: [
		{
			name: 'ntoskrnl.exe',
			path: 'C:\\Windows\\System32\\ntoskrnl.exe',
			base: '0xFFFFF8001B000000',
			end: '0xFFFFF8001C200000',
			size: '18.0 MB',
			version: '10.0.22631.3880',
			timestamp: '2026-05-02',
			role: 'microsoft',
			roleLabel: '微软组件',
			vendor: null,
			suspicious: false
		},
		{
			name: 'nvlddmkm.sys',
			path: 'C:\\Windows\\System32\\DriverStore\\FileRepository\\nvmdi.inf_amd64\\nvlddmkm.sys',
			base: '0xFFFFF8012A000000',
			end: '0xFFFFF8012A800000',
			size: '8.0 MB',
			version: '32.0.15.6094',
			timestamp: '2026-04-11',
			role: 'third-party',
			roleLabel: '第三方',
			vendor: 'NVIDIA 显卡驱动',
			suspicious: true
		}
	],
	unloadedModules: [],
	comment: '示例注释：*** STOP: 0x000000D1',
	warnings: [],
	sample: true
};
