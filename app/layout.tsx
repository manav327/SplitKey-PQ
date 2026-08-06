import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SplitKey PQ",
  description:
    "Post-quantum file protection that requires a Face ID-authorized cryptographic share from an iPhone.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className="dark h-full antialiased"
    >
      <body className="min-h-full flex flex-col">{children}</body>
    </html>
  );
}
