import { Shield, Link, Mail, Image, FileSearch } from 'lucide-react'
import portrait from '../assets/athena-portrait.webp'

export default function Landing({ onEnter }) {
  return (
    <main className="landing" id="home">
      <header className="landing-nav">
        <a className="landing-brand" href="#home"><Shield size={19} aria-hidden="true"/> ATHENA</a>
        <nav aria-label="Website"><a href="#home">Home</a><a href="#platform">Platform</a><a href="#about">About</a></nav>
        <button className="btn-gold landing-outline" onClick={onEnter}>Launch Athena</button>
      </header>
      <section className="landing-hero">
        <div className="landing-copy">
          <h1>Athena AI</h1>
          <p>An agentic AI cybersecurity assistant built to protect individuals against phishing and digital threats.</p>
          <button className="btn-gold" onClick={onEnter}>Launch Athena</button>
        </div>
        <div className="hero-art"><img src={portrait} alt="Athena real" width="328" height="437"/></div>
      </section>
      <section className="landing-section" id="platform">
        <h2>Support</h2>
        <div className="capabilities">{[[Link,'URLs'],[Mail,'Emails'],[Image,'Images'],[FileSearch,'Documents']].map(([Icon,title])=><article key={title}><Icon size={23} aria-hidden="true"/><h3>{title}</h3></article>)}</div>
      </section>
      <section className="landing-section about-section" id="about">
        <h2>About ATHENA</h2>
        <p>Inspired by Athena, the Greek goddess of wisdom and protection of cities, ATHENA AI helps individuals identify phishing and digital threats.</p>
        <p>Beyond a basic language-model interface, ATHENA combines agentic AI, LangChain, LangGraph, retrieval-augmented generation (RAG), security tools and guardrails for structured, evidence-driven investigations.</p>
        
        <p className="landing-kicker team-label">DEVELOPED BY</p>
        <div className="team">{['Iheb Ibnelouafi','Ahmed Hammemi','Mehdi Dridi'].map(x=><span key={x}>{x}</span>)}</div>
      </section>
      <footer className="landing-footer"><span>ATHENA AI</span><a href="#home">Back to top ↑</a></footer>
    </main>
  )
}
