/**
 * Editorial notes for /2026: what drove each spike, and the outlook.
 *
 * Every cause names a source. `evidence` says how far that source goes, because
 * "AI found these" is a claim about a named company and only some of them have
 * made it. Totals are computed from the data, not typed here.
 */

export type Evidence = 'ai-stated' | 'internal-stated' | 'scheduled' | 'not-stated';

export const EVIDENCE_LABEL: Record<Evidence, string> = {
  'ai-stated': 'Vendor credits AI',
  'internal-stated': 'Vendor credits its own review',
  scheduled: 'Regular release',
  'not-stated': 'Vendor gives no reason',
};

export interface Source {
  label: string;
  href: string;
}

export interface SpikeNote {
  month: number;
  title: string;
  parts: Array<{ evidence: Evidence; text: string; sources: Source[] }>;
}

const CISCO_BLOG: Source = {
  label: 'Cisco, June 2',
  href: 'https://blogs.cisco.com/security/strengthening-the-foundation-a-predictable-customer-focused-response-to-ai-accelerated-vulnerability-discovery',
};
const CISCO_RULES: Source = {
  label: 'Cisco disclosure policy',
  href: 'https://sec.cloudapps.cisco.com/security/center/resources/risk-based-disclosure',
};
const splunk = (id: string): Source => ({
  label: `Splunk ${id}`,
  href: `https://advisory.splunk.com/advisories/${id}`,
});

export const SPIKES: SpikeNote[] = [
  {
    month: 3,
    title: 'Cisco’s scheduled firewall release',
    parts: [
      {
        evidence: 'scheduled',
        text: 'Cisco published 50 CVEs on March 4, nearly all in the firewall release it puts out twice a year, and records 40 of them as found by its own staff. This was before Anthropic announced Claude Mythos and Project Glasswing on April 7, and we found no statement linking it to AI.',
        sources: [
          {
            label: 'Cisco advisory, March 4',
            href: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ikev2-dos-eBueGdEG',
          },
          { label: 'Project Glasswing', href: 'https://www.anthropic.com/glasswing' },
        ],
      },
    ],
  },
  {
    month: 5,
    title: 'Palo Alto Networks scans its own code',
    parts: [
      {
        evidence: 'ai-stated',
        text: 'Palo Alto Networks, a Glasswing launch partner, published 26 CVEs on May 13. It says it usually publishes fewer than five a month, and that most of these findings came from AI models scanning its code: Claude Mythos, Claude Opus 4.7 and GPT-5.5-Cyber. It does not say which CVEs came from AI, and one outside analyst disputes its count and how much credit AI deserves.',
        sources: [
          {
            label: 'Palo Alto Networks, May 13',
            href: 'https://www.paloaltonetworks.com/blog/2026/05/defenders-guide-frontier-ai-impact-cybersecurity-may-2026-update/',
          },
          {
            label: 'The dispute',
            href: 'https://www.flyingpenguin.com/palo-alto-defenders-guide-refutes-mythos-claim/',
          },
        ],
      },
    ],
  },
  {
    month: 8,
    title: 'A large Cisco release for Splunk',
    parts: [
      {
        evidence: 'not-stated',
        text: 'Cisco’s Splunk products account for 110 of the 125 CVEs published on August 19. The advisories do not say why there were so many, and most of these CVEs credit nobody. Where someone is credited, it is usually a Splunk employee.',
        sources: [splunk('SVD-2026-0801')],
      },
      {
        evidence: 'internal-stated',
        text: 'Cisco’s new schedule also began in July: fixes from its own code reviews now ship on the first and third Wednesday of the month. Cisco says AI tools are finding bugs faster than its old process could handle, and that it runs its own AI discovery system across its products. It does not name the models.',
        sources: [CISCO_BLOG],
      },
    ],
  },
  {
    month: 9,
    title: 'Cisco reviews ISE, firewalls and Nexus Dashboard',
    parts: [
      {
        evidence: 'internal-stated',
        text: 'Cisco published 79 CVEs on September 16. Its hardening releases for these products say they came from “a comprehensive internal security review” that fixed “multiple internally discovered vulnerabilities”. Not everything that day was found in-house: Cisco records 37 of the 79 as reported by outsiders.',
        sources: [
          {
            label: 'Cisco notice, September 16',
            href: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-notice-jfxK98ZP',
          },
        ],
      },
    ],
  },
  {
    month: 10,
    title: 'Two Cisco release days',
    parts: [
      {
        evidence: 'internal-stated',
        text: 'Most of October’s CVEs landed on two Wednesdays, the 7th and the 21st. Cisco’s Splunk team had moved its September advisories to October 7, which pushed some CVEs from one month into the next. Some of its October advisories describe “internally identified vulnerabilities” and give one CVE to each group of similar bugs.',
        sources: [splunk('SVD-2026-0901'), splunk('SVD-2026-1008')],
      },
    ],
  },
  {
    month: 11,
    title: 'Fortinet’s AI-assisted testing, and Cisco’s largest Splunk release',
    parts: [
      {
        evidence: 'ai-stated',
        text: 'Fortinet shipped fixes on October 21 and published the details on November 10, giving customers about three weeks to patch first. It says the fixes came from adding frontier AI models to its product testing, and thanks Anthropic, OpenAI, Google and SpaceX. Many of the advisories credit a Fortinet employee “with the use of the frontier AI model: Claude Mythos”.',
        sources: [
          {
            label: 'Fortinet, October 21',
            href: 'https://www.fortinet.com/blog/ciso-collective/fortinet-releases-security-hardening-release-for-multiple-products',
          },
        ],
      },
      {
        evidence: 'not-stated',
        text: 'Cisco’s Splunk advisories of November 18 cover SOAR, Enterprise Security and Enterprise. They give each bug its own CVE instead of grouping them as some did in October, which makes the month look larger by comparison. They do not explain the volume, and most credit nobody.',
        sources: [splunk('SVD-2026-1103'), splunk('SVD-2026-1106'), splunk('SVD-2026-1108')],
      },
    ],
  },
];

export interface OutlookNote {
  title: string;
  text: string;
  basis: string;
  sources: Source[];
}

export const OUTLOOK: OutlookNote[] = [
  {
    title: 'Volume stays high and arrives in bursts',
    text: 'We expect more days with dozens of CVEs, tied to vendor release calendars. The first one to plan for is Cisco’s next hardening release on January 20.',
    basis:
      'Cisco has announced that date, and Palo Alto Networks says its AI scanning is not “one-and-done”. FIRST’s February forecast of about 51,000 CVEs across all vendors in 2027 looks too low: Cisco cites more than 120,000 for 2026 by December 12. FIRST’s own range runs from about 19,000 to 139,000.',
    sources: [
      {
        label: 'Cisco notice, November 4',
        href: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-notice-I8z3n6lK',
      },
      { label: 'FIRST forecast', href: 'https://www.first.org/blog/20260211-vulnerability-forecast-2026' },
      { label: 'Cisco, December 22', href: 'https://blogs.cisco.com/security/the-exploitation-gap-is-widening' },
    ],
  },
  {
    title: 'CVE counts get harder to compare',
    text: 'One vendor may publish 40 CVEs for 40 bugs while another publishes five for the same number. We expect counts to say more about disclosure policy, and less about product quality, than they did before.',
    basis:
      'Since July, Cisco has grouped similar bugs in its hardening releases under one CVE. Its Splunk advisories did the same for some October fixes, then gave each bug its own CVE in November.',
    sources: [CISCO_RULES, splunk('SVD-2026-1008')],
  },
  {
    title: 'Less time between a fix and an attack',
    text: 'We expect more attacks within days of a patch, because AI helps attackers turn a published fix into a working exploit. For internet-facing firewalls, VPNs and management consoles, a monthly patch cycle will often be too slow.',
    basis:
      'Fortinet expects the gap between disclosure and exploitation to keep shrinking, and Qualys predicts more bugs exploited on or before the day they are disclosed.',
    sources: [
      {
        label: 'Fortinet, October 21',
        href: 'https://www.fortinet.com/blog/ciso-collective/fortinet-releases-security-hardening-release-for-multiple-products',
      },
      {
        label: 'Qualys, December 2',
        href: 'https://blog.qualys.com/product-tech/2026/12/02/cybersecurity-predictions-2027-speed-and-proof',
      },
    ],
  },
  {
    title: 'Vendors that publish more may be the ones looking harder',
    text: 'A jump in CVEs can mean a vendor is finding and fixing old bugs. We will be watching who found each CVE and whether it was exploited, more than the totals.',
    basis:
      'This is our reading of the 2026 discovery data above. It would be wrong if CVEs found in-house keep being exploited nearly as often as those reported by outsiders, as they were in 2026.',
    sources: [],
  },
];

export const ARTEX_SOURCES: Source[] = [
  {
    label: 'The Hacker News, December 12',
    href: 'https://thehackernews.com/2026/12/nemesiis-hackers-use-artex-ai-to-hunt.html',
  },
  {
    label: 'Palo Alto Networks, December 17',
    href: 'https://www.paloaltonetworks.com/blog/security-operations/artex-breached-divd-in-1-3-seconds-cortex-stopped-the-same-ai-swarm-at-stage-1/',
  },
];
