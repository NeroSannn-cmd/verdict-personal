import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";

const geistSans = localFont({
  src: "./fonts/GeistVF.woff",
  variable: "--font-geist-sans",
});
const geistMono = localFont({
  src: "./fonts/GeistMonoVF.woff",
  variable: "--font-geist-mono",
});

export const metadata: Metadata = {
  title: "Verdict — from sample to deployed detection",
  // <meta name="description">. Kept to ~152 chars so neither Google (~155-160)
  // nor Bing truncates it in SERPs — Bing's URL-inspection flagged the prior
  // 229-char version as "too long" (2026-06-25). The longer marketing pitch
  // still lives in the OG/Twitter descriptions below, which have no such cap.
  description:
    "Upload a file, get a verdict — a triage report with MITRE ATT&CK and IOCs, plus tested YARA/Sigma/SPL/KQL rules. For analysts without a 10-person SOC.",
  metadataBase: new URL("http://localhost:3000"),
  // Canonical apex — collapses www/non-www and any query-string variants to one
  // indexable URL so crawl equity isn't split across duplicates.
  alternates: {
    canonical: "http://localhost:3000",
  },
  // Deprecated for Google ranking, still weakly read by Bing — cheap to keep and
  // it documents the term cluster we want to rank for. The real keyword signal
  // is the on-page copy + JSON-LD on the homepage.
  keywords: [
    "malware analysis",
    "threat detection",
    "YARA rules",
    "Sigma rules",
    "SIEM detection",
    "MITRE ATT&CK",
    "IOC extraction",
    "incident response",
    "static malware analysis",
    "detection engineering",
    "SOC tools",
    "threat intelligence",
    "Splunk SPL",
    "Sentinel KQL",
  ],
  // Be explicit rather than relying on crawler defaults: index + follow, and
  // allow full snippet/image/video preview so SERP entries render richly.
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-snippet": -1,
      "max-image-preview": "large",
      "max-video-preview": -1,
    },
  },
  icons: {
    icon: "/favicon.svg",
  },
  openGraph: {
    title: "Verdict — from sample to deployed detection",
    description:
      "Detection & investigation for analysts who don't have a 10-person SOC. One upload → a verdict, a triage report, and tested YARA/Sigma/SPL/KQL detection rules.",
    url: "http://localhost:3000",
    siteName: "Verdict",
    type: "website",
    // Static, pre-rendered card (apps/web/scripts/gen-og.mjs). NOT a
    // dynamic next/og route — ImageResponse 500s on the OpenNext/Workers
    // edge runtime, so we ship a committed PNG asset instead.
    images: [
      {
        url: "/og.png",
        width: 1200,
        height: 630,
        alt: "Verdict — from sample to deployed detection",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "Verdict — from sample to deployed detection",
    description:
      "Detection & investigation for analysts who don't have a 10-person SOC.",
    images: ["/og.png"],
  },
};

// Minimal root. Auth context lives in (authed)/layout.tsx; public-page
// chrome lives in (public)/layout.tsx. Keeping this layout free of
// Clerk is what lets the static analyser classify (public)/* and
// app/page.tsx as ●/○ so OpenNext R2 ISR can cache them.
export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable}`}>
        {children}
      </body>
    </html>
  );
}
