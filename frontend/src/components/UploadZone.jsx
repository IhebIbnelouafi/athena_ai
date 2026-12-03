import { useRef, useState } from 'react'
import { UploadCloud } from 'lucide-react'
import { analyzeFile } from '../api'
import { ErrorBanner, Spinner } from './States'
export default function UploadZone({mode,busy,onRun}) {
  const input = useRef(null)
  const [file,setFile] = useState(null), [error,setError] = useState(''), [drag,setDrag] = useState(false)
  const extensions = mode==='image'?['.png','.jpg','.jpeg']:['.eml','.pdf','.txt','.png','.jpg','.jpeg']
  function choose(f) {
    if(!f||busy)return
    setError('');setFile(null)
    if(!extensions.some(x=>f.name.toLowerCase().endsWith(x)))return setError('Unsupported file type.')
    if(f.size===0||f.size>10*1024*1024)return setError('Choose a non-empty file up to 10 MB.')
    setFile(f)
  }
  return <section className="panel">
    <button type="button" className={`upload ${drag?'upload--drag':''}`} disabled={busy} onClick={()=>input.current.click()} onDragOver={e=>{e.preventDefault();if(!busy)setDrag(true)}} onDragLeave={()=>setDrag(false)} onDrop={e=>{e.preventDefault();setDrag(false);choose(e.dataTransfer.files[0])}}>
      <UploadCloud size={40} className="upload__icon"/><h3 className="upload__title">Drop a suspicious {mode==='image'?'image':'file'}</h3><p className="upload__hint">{extensions.join(' · ')} · Maximum 10 MB · Click to browse</p>
    </button><input ref={input} type="file" hidden accept={extensions.join(',')} disabled={busy} onChange={e=>{choose(e.target.files[0]);e.target.value=''}}/>
    {error&&<ErrorBanner message={error}/>}
    {file&&<div className="file-info"><div><p className="file-info__name">{file.name}</p><p className="file-info__meta">{(file.size/1024).toFixed(1)} KB</p></div><button className="btn-gold" disabled={busy} onClick={()=>onRun(()=>analyzeFile(file))}>{busy&&<Spinner/>} {busy?'Inspecting…':'Analyze'}</button></div>}
  </section>
}
