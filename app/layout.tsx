import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "WebSec Checker — Website Security Header Scanner",
  description:
    "Enter a website URL and get a 0-100 security score: HTTPS, HSTS, CSP and other security headers checked server-side, with plain-language fixes.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
