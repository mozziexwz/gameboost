import {Children, isValidElement, ReactNode, useLayoutEffect, useRef, useState} from 'react'
import {api, errorText, modes, Overview, routeModes, RouteMode, Transport} from '../api'
import {Banner, Modal, Spinner} from '../components'
import {canCheck, CheckState, checkLabel, shortResult} from './Check'

const conflictFixes: Record<string, {label: string, message: string, confirm: string}> = {
    proxybridge: {
        label: '停止 ProxyBridge',
        message: 'GAMEBOOST 会退出 ProxyBridge 并停止其后台服务（ProxyBridgeSvc）。确定继续吗？',
        confirm: '停止',
    },
    firewall: {
        label: '清除防火墙阻止规则',
        message: '将删除当前 GAMEBOOST 程序路径上阻止分流中继的本地入站规则。确定继续吗？',
        confirm: '清除规则',
    },
}

const stateText = {
    idle: '未加速',
    starting: '正在开始加速…',
    running: '加速中',
    stopping: '正在停止加速…',
}

// CheckSummary is the one-line form of the network check on the home page.
function CheckSummary(props: {check: CheckState}) {
    const {result: r, running, error} = props.check
    if (running) return <span className="summary none"><Spinner/>正在检测出口 IPv4 和延迟…</span>
    if (error) return <span className="summary"><b className="bad">检测失败</b></span>
    if (!r) return <span className="summary none"><span>IPv4 —</span><span>入口 —</span><span>目标 —</span></span>
    return (
        <span className="summary">
            <span>IPv4 <b className={r.exitIP ? '' : 'bad'}>{r.exitIP || '查询失败'}</b></span>
            <span>入口 <b className={r.entrance.ok ? 'ok' : 'bad'}>{shortResult(r.entrance)}</b></span>
            <span>目标 <b className={r.exit.ok ? 'ok' : 'bad'}>{shortResult(r.exit)}</b></span>
        </span>
    )
}

// Keep the controls visible even when several conflicts arrive together.
function HomeAlerts({children}: {children: ReactNode}) {
    const alerts = Children.toArray(children).filter(isValidElement)
    const [index, setIndex] = useState(0)
    const area = useRef<HTMLDivElement>(null)
    const [details, setDetails] = useState('')
    const [expanded, setExpanded] = useState(false)
    const current = alerts.length ? index % alerts.length : 0
    useLayoutEffect(() => {
        const text = area.current?.querySelector('.banner-text')
        setDetails(text && text.scrollHeight > text.clientHeight + 1 ? text.textContent ?? '' : '')
    }, [children, current])
    if (!alerts.length) return null
    return <div className="home-alerts" ref={area}>
        {alerts[current]}
        {details && <button className="link small" onClick={() => setExpanded(true)}>展开</button>}
        {expanded && details && <Modal title="提示详情" onClose={() => setExpanded(false)}>{details}</Modal>}
        {alerts.length > 1 && <button className="link small" onClick={() => setIndex(current + 1)}
                                     aria-label="下一条提示">{current + 1}/{alerts.length} ›</button>}
    </div>
}

export function Home(props: {
    notices: ReactNode
    overview: Overview
    refresh: () => Promise<void>
    confirm: (title: string, message: string, confirm: string, danger?: boolean) => Promise<boolean>
    check: CheckState
    goConfigs: () => void
    goCheck: () => void
    goRules: () => void
}) {
    const o = props.overview
    const st = o.status
    const busy = st.state === 'starting' || st.state === 'stopping'
    const running = st.state === 'running'
    const validConfigs = o.configs.filter(c => !c.error)
    const blocking = o.conflicts.filter(c => c.blocking)
    const [switching, setSwitching] = useState(false)
    const [warnings, setWarnings] = useState<string[]>([])
    // A retry can fail with the same text before React renders the clear.
    // Reset paging only on a new failure, never on an overview refresh.
    const [error, updateError] = useState({id: 0, message: ''})
    const setError = (message: string) => updateError(prev => ({id: message ? prev.id + 1 : prev.id, message}))
    const [fixing, setFixing] = useState('')
    const [fixReport, setFixReport] = useState<string[]>([])

    const current = validConfigs.find(c => c.current)
    const configLocked = st.state !== 'idle' || props.check.running
    const checkingTitle = props.check.running ? '出口检测中不能切换，请稍候' : undefined
    const global = o.mode === 'global'
    const exclusions = o.excludedProcesses.length + o.excludedFolders.length
    const routeCount = o.mode === 'ip' ? (o.targets ?? []).length : (o.processes ?? []).length + (o.processFolders ?? []).length
    const proxyHint = global ? '全局模式已接管未排除程序，系统代理开关停用。切回进程或 IP 模式会恢复原先的开关设置。'
        : running && !routeCount ? '当前仅使用系统代理，请直接停止加速' : '让遵循 Windows 系统代理的应用也通过当前节点连接'
    const canStart = !busy && !switching && !props.check.running && o.elevated && !o.lockError && !!current && (global || routeCount > 0 || o.systemProxy) && blocking.length === 0
    // Only a node that serves UDP offers the choice. While accelerating the
    // control shows what is in use, which is TCP after a UDP fallback.
    const shownTransport = st.state === 'idle' || !st.transport ? o.transport : st.transport

    const toggleProxy = async () => {
        setSwitching(true)
        setError('')
        try {
            await api.setSystemProxy(!o.systemProxy)
        } catch (e) {
            setError(errorText(e))
        } finally {
            await props.refresh()
            setSwitching(false)
        }
    }

    const toggle = async () => {
        setError('')
        try {
            if (running) {
                const processes = o.mode === 'process' ? await api.runningProcesses() : []
                if (o.mode !== 'process' || processes.length > 0) {
                    const note = processes.length ? `正在运行 ${processes.join('、')}。` : ''
                    if (!await props.confirm('停止加速', note + '停止加速会断开代理连接。确定停止吗？', '停止加速', true)) return
                }
                await api.stop()
                setWarnings([])
            } else {
                setWarnings(await api.start())
            }
        } catch (e) {
            setError(errorText(e))
        } finally {
            await props.refresh()
        }
    }

    const select = async (name: string) => {
        setError('')
        try {
            await api.selectConfig(name)
        } catch (e) {
            setError(errorText(e))
        }
        await props.refresh()
    }

    const chooseTransport = async (t: Transport) => {
        setError('')
        try {
            await api.setTransport(t)
        } catch (e) {
            setError(errorText(e))
        }
        await props.refresh()
    }

    const chooseMode = async (mode: RouteMode) => {
        setSwitching(true)
        setError('')
        try {
            await api.setMode(mode)
        } catch (e) {
            setError(errorText(e))
        }
        await props.refresh()
        setSwitching(false)
    }

    const fixConflict = async (fix: string) => {
        const action = conflictFixes[fix]
        if (!action || !await props.confirm(action.label, action.message, action.confirm, true)) return
        setFixing(fix)
        setError('')
        setFixReport([])
        try {
            setFixReport(await api.fixConflict(fix))
        } catch (e) {
            setError(errorText(e))
        } finally {
            setFixing('')
            await props.refresh()
        }
    }

    // One button per fix, even when two conflicts share it.
    const fixShown = new Set<string>()
    const fixAction = (fix: string) => {
        const action = conflictFixes[fix]
        if (!o.elevated || !action || fixShown.has(fix) || configLocked) return undefined
        fixShown.add(fix)
        return {label: action.label, onClick: () => fixConflict(fix), busy: !!fixing}
    }

    const note = global ? '局域网直连，排除程序仍受整机 DNS 防泄露保护' +
        (!current ? ' · 请先选择节点配置' : running && st.transport ? ' · ' + st.transport.toUpperCase() : '') +
        (running && st.systemProxy?.length ? ' · 已接管第三方代理' : '')
        : running ? [
            routeCount === 0 ? '仅系统代理' : '',
            st.transport ? `经 ${st.transport.toUpperCase()} 连接节点` : '',
            st.systemProxy && st.systemProxy.length > 0
                ? `已接管第三方代理（${st.systemProxy.join('、')}）` : '',
        ].filter(Boolean).join(' · ')
        : st.state === 'starting' ? '正在加载分流组件…'
        : st.state === 'stopping' ? '正在断开连接并卸载分流驱动…'
        : !current ? '请先选择节点配置'
        : routeCount === 0 && o.systemProxy ? '仅系统代理，不启用透明分流和 DNS 防泄露'
        : routeCount === 0 ? (o.mode === 'ip' ? '请先添加并保存目标 IP' : '请先添加并保存加速进程或文件夹')
        : '开始加速后再打开对应程序'

    return (
        <div className="page home">
            <HomeAlerts key={error.id}>
                {running && st.lastError && <Banner kind="error">{st.lastError}</Banner>}
                {error.message && <Banner kind="error" onClose={() => setError('')}>{error.message}</Banner>}
                {props.notices}
                {o.lockError && <Banner kind="error">{o.lockError}</Banner>}
                {!o.elevated && <Banner kind="error">程序没有以管理员身份运行，无法开始加速。请右键程序选择“以管理员身份运行”。</Banner>}
                {o.settingsError && <Banner kind="warn">{o.settingsError}</Banner>}
                {o.conflicts.map(c => (
                    <Banner key={c.message} kind={c.blocking ? 'error' : 'warn'} action={fixAction(c.fix)}>{c.message}</Banner>
                ))}
                {fixReport.length > 0 && <Banner kind="info" onClose={() => setFixReport([])}>{fixReport.join('；')}</Banner>}
                {warnings.map(w => <Banner key={w} kind="warn" onClose={() => setWarnings(ws => ws.filter(x => x !== w))}>{w}</Banner>)}
                {props.check.result?.dnsError && (
                    <Banner kind="warn" action={{label: '详情', onClick: props.goCheck}}>
                        节点 DNS 解析异常，加速后域名可能无法解析，详情见出口检测。
                    </Banner>
                )}
            </HomeAlerts>
            <section className="lines">
                <div className="line">
                    <span className="line-label">节点配置</span>
                    {validConfigs.length === 0
                        ? <span className="muted">还没有可用的节点配置，请先<button className="link" onClick={props.goConfigs}>导入配置</button></span>
                        : (
                            <select aria-label="当前节点" value={current?.name ?? ''} disabled={configLocked}
                                    title={checkingTitle ?? (st.state !== 'idle' ? '加速中不能切换配置，请先停止加速' : undefined)}
                                    onChange={e => select(e.target.value)}>
                                {!current && <option value="" disabled>请选择节点配置</option>}
                                {validConfigs.map(c => <option key={c.name} value={c.name}>{c.name.replace(/\.json$/i, '')}</option>)}
                            </select>
                        )}
                    <span className="line-actions">
                        {current?.udp && !current.tcp && <span className="badge">UDP</span>}
                        {current?.udp && current.tcp && (
                            <div className="segmented compact" role="group" aria-label="连接方式"
                                 title={checkingTitle ?? (st.state !== 'idle' ? '加速中不能切换连接方式，请先停止加速' : 'UDP 连不上节点时会自动改用 TCP')}>
                                {(['tcp', 'udp'] as Transport[]).map(t => (
                                    <button key={t} className={t === shownTransport ? 'on' : ''} disabled={configLocked}
                                            onClick={() => t !== o.transport && chooseTransport(t)}>{t.toUpperCase()}</button>
                                ))}
                            </div>
                        )}
                        <button className="link" onClick={props.goConfigs}>管理</button>
                    </span>
                </div>
                <div className="line">
                    <span className="line-label">代理模式</span>
                    <div className="route-choice">
                        <div className="segmented compact" role="group" aria-label="代理模式">
                            {routeModes.map(mode => <button key={mode} className={o.mode === mode ? 'on' : ''}
                                aria-pressed={o.mode === mode} disabled={st.state !== 'idle' || switching || !!o.lockError}
                                onClick={() => mode !== o.mode && chooseMode(mode)}>{modes[mode]}</button>)}
                        </div>
                        <span className="muted small">{global
                            ? exclusions ? '已排除 ' + exclusions + ' 项' : '不排除（全部代理）'
                            : '已配置 ' + routeCount + ' 项'}</span>
                        <span title={proxyHint}>
                            <button className="proxy-switch" role="switch" aria-checked={!global && o.systemProxy}
                                    disabled={global || busy || switching || !!o.lockError || (!running && props.check.running)}
                                    title={proxyHint} onClick={toggleProxy}>系统代理</button>
                            {global && <span className="muted small">全局停用</span>}
                        </span>
                        {st.localProxy && <code className="proxy-address">{st.localProxy}</code>}
                    </div>
                    <button className="link" onClick={props.goRules}>管理</button>
                </div>
                <div className="line">
                    <span className="line-label">出口检测</span>
                    <CheckSummary check={props.check}/>
                    <span className="line-actions">
                        <button className="small" onClick={props.check.run} disabled={!canCheck(o, props.check)}>{checkLabel(props.check)}</button>
                        <button className="link" onClick={props.goCheck}>详情</button>
                    </span>
                </div>
            </section>

            <section className="home-foot">
                <div className="state-block">
                    <div className={'state-title ' + st.state}>
                        <span className="dot"/>{running && st.lastError ? '连接异常' : stateText[st.state]}
                        {global && o.strictGlobal && <span className="badge" title={exclusions
                            ? '未知来源的公网连接将被阻断' : '未知来源的公网连接将经节点代理'}>严格防泄露</span>}
                    </div>
                    {note && <div className={global ? 'state-note global-note' : 'state-note'} title={note}>{note}</div>}
                </div>
                <button className={'hero-button ' + (running ? 'stop' : 'start')} disabled={running ? busy || switching : !canStart} onClick={toggle}>
                    {busy && <Spinner/>}
                    {running ? '停止加速' : st.state === 'starting' ? '正在开始…' : st.state === 'stopping' ? '正在停止…' : '开始加速'}
                </button>
            </section>
        </div>
    )
}
