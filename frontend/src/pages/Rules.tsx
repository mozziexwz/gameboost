import {useEffect, useState} from 'react'
import {api, errorText, Overview} from '../api'
import {Banner, Card} from '../components'

export function Rules(props: {overview: Overview, refresh: () => Promise<void>, onDirtyChange: (dirty: boolean) => void}) {
    const o = props.overview
    const {onDirtyChange} = props
    const idle = o.status.state === 'idle'
    const ip = o.mode === 'ip'
    const [ruleType, setRuleType] = useState<'processes' | 'folders'>('processes')
    const folders = !ip && ruleType === 'folders'
    const savedProcesses = (o.processes ?? []).join('\n')
    const savedFolders = (o.processFolders ?? []).join('\n')
    const savedTargets = (o.targets ?? []).join('\n')
    const [processText, setProcessText] = useState(savedProcesses)
    const [folderText, setFolderText] = useState(savedFolders)
    const [targetText, setTargetText] = useState(savedTargets)
    const [working, setWorking] = useState(false)
    const [message, setMessage] = useState<{kind: 'error' | 'info', text: string} | null>(null)

    useEffect(() => setProcessText(savedProcesses), [savedProcesses])
    useEffect(() => setFolderText(savedFolders), [savedFolders])
    useEffect(() => setTargetText(savedTargets), [savedTargets])

    const [text, setText] = ip ? [targetText, setTargetText]
        : folders ? [folderText, setFolderText] : [processText, setProcessText]
    const processesDirty = processText !== savedProcesses
    const foldersDirty = folderText !== savedFolders
    const processRulesDirty = processesDirty || foldersDirty
    const ipDirty = targetText !== savedTargets
    const currentDirty = ip ? ipDirty : processRulesDirty
    const label = ip ? '目标 IP' : folders ? '加速文件夹' : '加速进程'

    useEffect(() => {
        onDirtyChange(processRulesDirty || ipDirty)
        return () => onDirtyChange(false)
    }, [processRulesDirty, ipDirty, onDirtyChange])

    const run = async (fn: () => Promise<void>, reload = true) => {
        setMessage(null)
        setWorking(true)
        try {
            await fn()
            if (reload) await props.refresh()
        } catch (e) {
            setMessage({kind: 'error', text: errorText(e)})
        } finally {
            setWorking(false)
        }
    }

    const pick = () => run(async () => {
        const paths = folders ? [await api.pickProcessFolder()].filter(Boolean) : await api.pickProcessFiles()
        if (paths.length > 0) {
            const current = text.split('\n').filter(Boolean)
            const added = paths.filter(path => !current.includes(path))
            if (!added.length) {
                setMessage({kind: 'info', text: '所选条目已在清单中。'})
                return
            }
            setText([...new Set([...current, ...added])].join('\n'))
            setMessage({kind: 'info', text: '已添加到清单，请点击保存。'})
        }
    }, false)

    const save = () => run(async () => {
        if (ip) {
            setTargetText((await api.setTargets(targetText.split('\n'))).join('\n'))
        } else {
            const result = await api.setProcessRules(processText.split('\n'), folderText.split('\n'))
            setProcessText(result.processes.join('\n'))
            setFolderText(result.processFolders.join('\n'))
        }
        setMessage({kind: 'info', text: ip ? '已保存目标 IP' : '已保存程序和文件夹规则'})
    })

    const selectRuleType = (type: 'processes' | 'folders') => {
        setMessage(null)
        setRuleType(type)
    }

    return (
        <div className="page fill">
            <Card className="fill rules-card" title={ip ? '目标 IP' : '进程规则'} actions={
                <div className="segmented compact" role="group" aria-label="代理模式">
                    <button className={!ip ? 'on' : ''} aria-pressed={!ip} disabled={!idle || working}
                            onClick={() => run(() => api.setMode('process'))}>进程模式{processRulesDirty && ' *'}</button>
                    <button className={ip ? 'on' : ''} aria-pressed={ip} disabled={!idle || working}
                            onClick={() => run(() => api.setMode('ip'))}>IP 模式{ipDirty && ' *'}</button>
                </div>
            }>
                <div className="route-choice">
                    {!ip && (
                        <div className="segmented compact" role="group" aria-label="进程规则类型">
                            <button className={!folders ? 'on' : ''} aria-pressed={!folders} disabled={working}
                                    onClick={() => selectRuleType('processes')}>程序{processesDirty && ' *'}</button>
                            <button className={folders ? 'on' : ''} aria-pressed={folders} disabled={working}
                                    onClick={() => selectRuleType('folders')}>文件夹{foldersDirty && ' *'}</button>
                        </div>
                    )}
                    <p className="muted">{ip ? '每行填写一个目标 IPv4、IPv6 或 CIDR 网段。'
                        : folders ? '每行填写一个文件夹完整路径，代理其中及子文件夹中的程序。'
                        : '每行填写一个进程名或可执行文件完整路径，支持 * 通配符。'}</p>
                </div>
                {message && <Banner kind={message.kind} onClose={() => setMessage(null)}>{message.text}</Banner>}
                <textarea className="process-input" aria-label={label + '清单'} rows={3} value={text}
                          onChange={e => setText(e.target.value)}
                          placeholder={ip ? '203.0.113.10\n203.0.113.0/24' : folders ? 'D:\\Games\\MyGame' : 'Game.exe'}
                          spellCheck={false} disabled={!idle || working}/>
                <div className="form-actions">
                    {!ip && <button onClick={pick} disabled={!idle || working}>{folders ? '选择文件夹…' : '选择程序…'}</button>}
                    <button className="primary" onClick={save} disabled={!idle || working || !currentDirty}>保存</button>
                    {currentDirty && <span className="unsaved small" role="status">有未保存修改</span>}
                    {!idle && <span className="muted small">停止加速后可修改分流规则。</span>}
                </div>
            </Card>
        </div>
    )
}
