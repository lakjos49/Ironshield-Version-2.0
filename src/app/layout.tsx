import "./globals.css";
import { ReactNode } from "react";

export const metadata = {
  title: "IRONSHIELD - APK Analyzer",
  description: "Android Malware Detection System",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-black text-white">{children}</body>
    </html>
  );
}
