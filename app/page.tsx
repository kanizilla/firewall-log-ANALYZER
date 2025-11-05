"use client";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Shield,
  AlertTriangle,
  Eye,
  Server,
  XCircle,
  ListChecks,
  Info,
  CheckCircle,
  Activity, 
  Lock,
  Wifi, // New icon for High Priority
} from "lucide-react";

// Define types for the report including 'extreme'
type AnalysisLevel = "extreme" | "high" | "warn" | "safe";

// --- Utility Function: Detect Port Scan (Keyword-based) ---
const detectPortScan = (firewallLines: string[]) => {
    const scanResults: string[] = [];
    let scanCount = 0;

    firewallLines.forEach(line => {
        // Detection based on the presence of the phrase 'port scan'
        if (line.toLowerCase().includes("port scan")) {
             scanResults.push(`[FIREWALL-SCAN]: Potential Port Scan (Keyword Match): ${line}`);
             scanCount++;
        }
    });

    return { scanResults, scanCount };
};
// --- END Utility Function ---


export default function SimpleLogAnalyzer() {
  // State to hold the raw text input
  const [firewallInput, setFirewallInput] = useState("");
  const [snortInput, setSnortInput] = useState("");

  // State for the counts
  const [logCount, setLogCount] = useState(0);
  const [maliciousCount, setMaliciousCount] = useState(0);
  const [snortAlertCount, setSnortAlertCount] = useState(0); // Total number of Snort lines
  const [highPriorityCount, setHighPriorityCount] = useState(0); // Total number of severe Snort lines

  // State for the accuracy result
  const [accuracy, setAccuracy] = useState<number | null>(null);

  // State to hold the actual threat lines
  const [detectedThreats, setDetectedThreats] = useState<string[]>([]);

  // State for the summary report
  const [analysisSummary, setAnalysisSummary] = useState<string | null>(null);
  const [analysisLevel, setAnalysisLevel] = useState<AnalysisLevel | null>(null);

  // Handle the analysis
  const handleAnalyze = () => {
    let allThreats: string[] = [];
    let malicious = 0;
    let highPriority = 0;
    let summaryMessage: string | null = null;
    let level: AnalysisLevel | null = null;
    
    // --- 1. Process Snort Alerts ---
    const snortLines = snortInput.split("\n").filter(line => line.trim() !== "");
    setSnortAlertCount(snortLines.length);

    const extremeKeyword = "priority: 1"; 
    const highPriorityKeywords = ["critical", "priority: high"]; 
    
    snortLines.forEach(line => {
      const lowerLine = line.toLowerCase();
      
      // EXTREME CHECK
      if (lowerLine.includes(extremeKeyword)) {
          highPriority++;
          allThreats.push(`[SNORT-EXTREME]: ${line}`);
          
          if (level !== "extreme") {
              const ipMatch = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+)\s*->\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+)/);
              const msgMatch = line.match(/\]\s*([^\[]+)\s*\[/); 
              const threatName = msgMatch ? msgMatch[1].trim() : "an EXTREME threat";
              const sourceIP = ipMatch ? ipMatch[1].split(':')[0] : "an attacker";
              summaryMessage = `EXTREME DANGER: ${threatName} was detected. Immediate action is required. Source: ${sourceIP}.`;
              level = "extreme";
          }
      } 
      // HIGH CHECK
      else if (highPriorityKeywords.some(keyword => lowerLine.includes(keyword))) {
        highPriority++;
        allThreats.push(`[SNORT-HIGH]: ${line}`);
        
        if (!summaryMessage && level !== "extreme") { 
            const msgMatch = line.match(/\]\s*([^\[]+)\s*\[/); 
            const threatName = msgMatch ? msgMatch[1].trim() : "a severe threat";
            summaryMessage = `HIGH ALERT: A ${threatName} was detected.`;
            level = "high";
        }
      } 
      // GENERAL SNORT ALERT (Restored Logic for comprehensive log output)
      else if (line.trim() !== "") {
        allThreats.push(`[SNORT]: ${line}`);
      }
    });
    setHighPriorityCount(highPriority);

    // --- 2. Firewall Log Analysis ---
    const firewallLines = firewallInput.split("\n").filter(line => line.trim() !== "");
    setLogCount(firewallLines.length);

    // Run Port Scan Detection and merge results
    const { scanResults, scanCount } = detectPortScan(firewallLines);
    allThreats.push(...scanResults);
    malicious += scanCount;
    
    // Check general malicious keywords
    const maliciousKeywords = ["block", "4444", "31337", "suspicious", "exploit", "trojan"];
    firewallLines.forEach(line => {
      const lowerLine = line.toLowerCase();
      
      if (maliciousKeywords.some(keyword => lowerLine.includes(keyword))) {
        // Prevent double counting if Port Scan keyword was also present
        if (!line.toLowerCase().includes("port scan")) {
             malicious++;
        }
        allThreats.push(`[FIREWALL]: ${line}`);
      }
    });
    setMaliciousCount(malicious);

    // --- 3. Set final summary message and level ---
    if (!summaryMessage) {
      if (malicious > 0) {
        summaryMessage = `WARNING: Malicious activity detected. ${malicious} firewall entries were flagged (including Port Scans/Blocks). Review the threat log.`;
        level = "warn";
      } else if (snortLines.length > 0) {
        summaryMessage = `INFO: ${snortLines.length} Snort alerts were logged, but none are high priority. Review the threat log.`;
        level = "warn";
      } else {
        summaryMessage = "ANALYSIS COMPLETE: No immediate threats were found in the provided logs.";
        level = "safe";
      }
    }
    
    // --- 4. Calculate Detection Coverage Percentage ---
    let detectionPercentage: number | null = null;
    if (firewallLines.length + snortLines.length > 0) {
        const totalLinesProcessed = firewallLines.length + snortLines.length;
        const totalThreatsDetected = malicious + highPriority; 
        
        detectionPercentage = (totalThreatsDetected / totalLinesProcessed) * 100;
        
        if (detectionPercentage > 100) detectionPercentage = 100;
        detectionPercentage = parseFloat(detectionPercentage.toFixed(2));
    }


    setDetectedThreats(allThreats);
    setAnalysisSummary(summaryMessage);
    setAnalysisLevel(level);
    setAccuracy(detectionPercentage);
  };

  // Function to clear all data
  const handleClear = () => {
    setFirewallInput("");
    setSnortInput("");
    setLogCount(0);
    setMaliciousCount(0);
    setSnortAlertCount(0);
    setHighPriorityCount(0);
    setDetectedThreats([]);
    setAnalysisSummary(null);
    setAnalysisLevel(null);
    setAccuracy(null);
  };

  // Helper to get styles for the report card (Includes 'extreme')
  const getReportStyles = () => {
    switch (analysisLevel) {
      case "extreme": // Magenta/Extreme
        return {
          icon: <Activity className="h-5 w-5 text-fuchsia-400 animate-pulse" />,
          cardClass: "border-fuchsia-500 bg-fuchsia-900/30",
          titleClass: "text-fuchsia-400",
          textClass: "text-fuchsia-200",
        };
      case "high": // Red
        return {
          icon: <AlertTriangle className="h-5 w-5 text-red-400" />,
          cardClass: "border-red-500 bg-red-900/30",
          titleClass: "text-red-400",
          textClass: "text-red-200",
        };
      case "warn": // Yellow
        return {
          icon: <Info className="h-5 w-5 text-yellow-400" />,
          cardClass: "border-yellow-500 bg-yellow-900/30",
          titleClass: "text-yellow-400",
          textClass: "text-yellow-200",
        };
      case "safe": // Green
        return {
          icon: <CheckCircle className="h-5 w-5 text-green-400" />,
          cardClass: "border-green-500 bg-green-900/30",
          titleClass: "text-green-400",
          textClass: "text-green-200",
        };
      default:
        return {};
    }
  };
  const reportStyles = getReportStyles();


  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-900 via-gray-950 to-black p-4 md:p-8 text-gray-100">
      <div className="max-w-4xl mx-auto">
        <header className="mb-6 text-center">
          <h1 className="text-3xl font-bold flex items-center justify-center gap-2 text-green-400">
            <Shield className="text-green-500" />
            Firewall Log Analyzer
          </h1>
          <p className="text-gray-400 mt-2">
            For Identifying Malicious Traffic Patterns
          </p>
        </header>

        {/* Input Section */}
        <Card className="mb-6 bg-gray-800 border-gray-700 text-gray-100">
          <CardHeader>
            <CardTitle className="text-blue-400">Paste Your Logs</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="firewall-input" className="text-gray-300">Wireshark / Firewall Logs</Label>
                <Textarea
                  id="firewall-input"
                  placeholder="Paste Wireshark (plain text) or Firewall logs here... Use 'port scan' keyword for detection."
                  rows={10}
                  value={firewallInput}
                  onChange={(e) => setFirewallInput(e.target.value)}
                  className="font-mono text-sm bg-gray-700 border-gray-600 text-green-300 placeholder-gray-500 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="snort-input" className="text-gray-300">Snort Alert Logs</Label>
                <Textarea
                  id="snort-input"
                  placeholder="Paste Snort alerts here... Use 'priority: 1' for EXTREME alert."
                  rows={10}
                  value={snortInput}
                  onChange={(e) => setSnortInput(e.target.value)}
                  className="font-mono text-sm bg-gray-700 border-gray-600 text-red-300 placeholder-gray-500 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Button onClick={handleAnalyze} className="w-full bg-blue-600 hover:bg-blue-700 text-white">
                <Shield className="mr-2 h-4 w-4" /> Analyze Pasted Logs
              </Button>
              <Button onClick={handleClear} className="w-full bg-transparent border border-gray-600 text-gray-300 hover:bg-gray-700 hover:border-gray-500" variant="outline">
                <XCircle className="mr-2 h-4 w-4" /> Clear Data
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Stats Section */}
        <Card className="mb-6 bg-gray-800 border-gray-700 text-gray-100">
          <CardHeader>
            <CardTitle className="text-blue-400">Security Overview</CardTitle>
          </CardHeader>
          <CardContent>
            {/* ADJUSTED GRID: Now supports 5 cards on medium screens and up */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              {/* Total Logs */}
              <div className="bg-gray-700 p-4 rounded-lg border border-gray-600 flex flex-col items-center">
                <Server className="w-8 h-8 text-blue-400 mb-2" />
                <p className="text-sm text-gray-300">Total Logs</p>
                <p className="text-2xl font-bold text-blue-300">{logCount}</p>
              </div>
              {/* Malicious Entries */}
              <div className="bg-gray-700 p-4 rounded-lg border border-gray-600 flex flex-col items-center">
                <AlertTriangle className="w-8 h-8 text-red-400 mb-2" />
                <p className="text-sm text-gray-300">Malicious Entries</p>
                <p className="text-2xl font-bold text-red-300">{maliciousCount}</p>
              </div>
              {/* Total Snort Alerts */}
              <div className="bg-gray-700 p-4 rounded-lg border border-gray-600 flex flex-col items-center">
                <Eye className="w-8 h-8 text-yellow-400 mb-2" />
                <p className="text-sm text-gray-300">Total Snort Alerts</p>
                <p className="text-2xl font-bold text-yellow-300">{snortAlertCount}</p>
              </div>
              {/* NEW: High Priority */}
              <div className="bg-gray-700 p-4 rounded-lg border border-gray-600 flex flex-col items-center">
                <Wifi className="w-8 h-8 text-purple-400 mb-2" />
                <p className="text-sm text-gray-300">High Priority</p>
                <p className="text-2xl font-bold text-purple-300">{highPriorityCount}</p>
              </div>
              {/* Detection Coverage Percentage */}
              <div className="bg-gray-700 p-4 rounded-lg border border-gray-600 flex flex-col items-center">
                <ListChecks className="w-8 h-8 text-green-400 mb-2" />
                <p className="text-sm text-gray-300">Detection Coverage</p>
                <p className="text-2xl font-bold text-green-300">
                    {accuracy !== null ? `${accuracy}%` : "N/A"}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Analysis Report Section */}
        {analysisSummary && (
          <Card className={`mb-6 ${reportStyles.cardClass} border`}>
            <CardHeader>
              <CardTitle className={`flex items-center gap-2 ${reportStyles.titleClass}`}>
                {reportStyles.icon}
                Analysis Report
              </CardTitle>
            </CardHeader>
            <CardContent>
              <p className={`text-lg ${reportStyles.textClass}`}>
                {analysisSummary}
              </p>
            </CardContent>
          </Card>
        )}

        {/* Detected Threats Log Section */}
        <Card className="bg-gray-800 border-gray-700 text-gray-100">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-red-400">
              <ListChecks /> Detected Threats Log
            </CardTitle>
          </CardHeader>
          <CardContent>
            {detectedThreats.length > 0 ? (
              <div className="bg-gray-900 text-white font-mono text-sm rounded-lg p-4 max-h-60 overflow-y-auto border border-gray-700">
                {detectedThreats.map((threat, index) => (
                  <div
                    key={index}
                    className={`flex items-start mb-1 ${
                      threat.includes("[SNORT-EXTREME]") // Magenta
                        ? "text-fuchsia-400" 
                        : threat.includes("[SNORT-HIGH]") // Red
                        ? "text-red-400"
                        : threat.includes("[FIREWALL-SCAN]") // Lime Green
                        ? "text-lime-300"
                        : threat.includes("[SNORT]") // Yellow (General Snort)
                        ? "text-yellow-400"
                        : "text-green-400" // General Firewall
                    }`}
                  >
                    <span className="mr-2 text-gray-500">{index + 1}.</span>
                    <p className="break-all">{threat}</p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-gray-400 text-center">
                No threats detected. Paste logs and click "Analyze".
              </p>
            )}
          </CardContent>
        </Card>

        {/* --- Security Mitigation Section --- */}
        <Card className="mt-6 bg-gray-800 border-gray-700 text-gray-100">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-purple-400">
              <Lock className="h-5 w-5" />
              Security Mitigation Strategies
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="mb-4 text-gray-300">
              When a threat is detected by this analyzer, immediate action is required. Here are general strategies to mitigate the most common attacks found in network logs:
            </p>
            <ul className="list-disc list-inside space-y-2 text-sm text-gray-400">
              <li>**Isolate and Block:** Immediately identify the **Source IP** noted in the extreme/high alerts and implement an **Egress/Ingress Firewall Rule** to block all traffic to and from that IP address.</li>
              <li>**Patch and Update:** Exploits targeting known vulnerabilities (often flagged by Snort) require patching the specific vulnerable service or operating system component.</li>
              <li>**Brute-Force Prevention:** Implement **Rate Limiting** on services like SSH (Port 22) and RDP (Port 3389) to automatically block any IP that fails to authenticate after a few attempts.</li>
              <li>**Port Scan Defense:** Configure your network firewalls to use **Adaptive Security** policies that temporarily blacklist any source IP that attempts to connect to a large number of closed or non-standard ports in a short duration.</li>
              <li>**Regular Audits:** Regularly audit and disable unnecessary network services and ports (e.g., ports like 4444 or 31337) to reduce the attack surface.</li>
            </ul>
          </CardContent>
        </Card>

      </div>
    </div>
  );
}