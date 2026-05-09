"use client";

import { useEffect, useState } from "react";

const facts = [
  "Android malware often hides inside cracked apps.",
  "Over 90% of mobile malware targets Android devices.",
  "Malicious APKs can steal passwords and messages.",
  "Banking trojans overlay fake login screens.",
  "Side-loaded APKs are the most common infection source.",
  "Some malware uses Accessibility Services to read everything on your screen.",
  "Ransomware on Android can lock your device and demand cryptocurrency.",
  "Hidden apps often remove their icon from the app drawer after installation.",
  "Repackaged APKs inject malicious code into popular, legitimate games.",
  "Stalkerware is frequently disguised as parental control or battery-saver apps.",
  "The AndroidManifest.xml file reveals the permissions requested by an APK.",
  "Droppers are apps that seem harmless but download malware in the background later.",
  "Many malicious apps try to gain Device Administrator privileges to prevent uninstallation.",
  "Adware can silently click ads in the background, draining your battery and data.",
  "SMS trojans secretly subscribe users to premium-rate services.",
  "Static analysis examines the APK code without running it to find threats.",
  "Dynamic analysis runs the APK in a sandbox to monitor its behavior in real-time.",
  "Polymorphic malware changes its code signature to evade antivirus detection.",
  "Cryptojacking malware silently mines cryptocurrency using your phone's processor.",
  "Phishing links in SMS messages (Smishing) often distribute malicious APKs.",
  "Obfuscation techniques are used by malware authors to make their code harder to analyze.",
  "Google Play Protect scans billions of apps daily to detect anomalous behavior.",
  "Spyware can secretly record audio, take photos, and track your live GPS location.",
  "Some advanced Android malware can even persist after a factory reset.",
  "A sudden drop in battery life or unusual data usage are strong indicators of a hidden malware infection.",
];

export default function Header() {
  const [index, setIndex] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => {
      setIndex((prev) => (prev + 1) % facts.length);
    }, 5000);

    return () => clearInterval(interval);
  }, []);

  return (
    <div className="relative w-full bg-slate-950 border-b border-slate-800/60 py-4 overflow-hidden flex flex-col items-center justify-center gap-3">
      {/* Subtle background ambient glow */}
      <div className="absolute top-0 left-1/2 -translate-x-1/2 w-3/4 h-full bg-cyan-500/5 blur-[50px] pointer-events-none" />

      {/* Rotating Fact */}
      <div
        key={index} // The key forces a re-render for smooth text swapping
        className="relative z-10 text-center text-cyan-400 font-semibold text-sm md:text-base tracking-wide px-4 transition-opacity duration-500"
      >
        {facts[index]}
      </div>

      {/* Stylish Credits Section */}
      <div className="relative z-10 flex flex-col md:flex-row items-center gap-2 md:gap-4 text-[10px] uppercase tracking-[0.2em] font-bold">
        {/* Developers */}
        <div className="flex items-center gap-2">
          <span className="text-slate-600">Built By</span>
          <span className="text-slate-300">Ram Pratap Singh</span>
          <span className="text-cyan-500/40">•</span>
          <span className="text-slate-300"> Lakshay Joshi </span>
          
        </div>

        {/* Divider (Hidden on mobile, visible on desktop) */}
        <div className="hidden md:block w-[1px] h-3 bg-slate-700" />

        {/* Supervisor */}
        <div className="flex items-center gap-2">
          <span className="text-slate-600">Supervised By</span>
          <span className="text-emerald-400/90">Dr. Arpita Jadhav Bhatt</span>
        </div>
      </div>
    </div>
  );
}
