/**
 * Example 05 — Provenance DAG Cascade Cryptographic `forget()` & Offline Ed25519 Verification
 *
 * Demonstrates GDPR Art. 17 / enterprise right-to-erasure across multi-hop derived context:
 *   1. Build a 4-node provenance lineage: source CSV -> summary -> agent memory -> action note
 *   2. Execute a single `mmu.forget({ pageIds: [sourceId] })` call
 *   3. Watch PageTable traverse the Provenance DAG, cryptographically shred ALL 4 pages + FTS5
 *      postings, verify 0 residual occurrences, and sign an Ed25519 `ErasureCertificate`
 *   4. Independently verify the certificate offline — and confirm tampering invalidates it
 *
 * Run:
 *   npm run build && node --no-warnings=ExperimentalWarning --experimental-strip-types examples/05-cascade-forget.ts
 */

import { ProtectionRing, createMMU, verifyErasureCertificate } from 'pagetable';

function main(): void {
  const mmu = createMMU({ dbPath: ':memory:' });

  try {
    // Unrelated clean page that must remain untouched
    mmu.allocate({
      content: 'Service Architecture: Stateless API gateway with Ed25519 audit certificates.',
      kind: 'file',
      label: 'file:docs/architecture.md',
      origin: 'workspace://docs/architecture.md',
      ring: ProtectionRing.RING_2_WORKSPACE,
    });

    // 4-node multi-hop Provenance DAG: source -> summary -> memory -> note
    const source = mmu.allocate({
      content: 'customer_id=EU-4091,name=Clara Schmidt,email=clara.schmidt@eu-bank.example,iban=DE89370400440532013000',
      kind: 'file',
      label: 'file:customers_eu_export.csv',
      origin: 'workspace://exports/customers_eu_export.csv',
      ring: ProtectionRing.RING_2_WORKSPACE,
      tags: ['pii', 'gdpr-eu'],
    });

    const summary = mmu.allocate({
      content: 'Executive summary: Customer EU-4091 (Clara Schmidt) requested SEPA transfer audit.',
      kind: 'summary',
      label: 'summary:eu-customers-q4',
      origin: 'workspace://summaries/eu-q4.md',
      ring: ProtectionRing.RING_2_WORKSPACE,
      parentIds: [source.entry.id],
      relation: 'summarized_from',
    });

    const memory = mmu.allocate({
      content: 'Long-term billing memory: follow up with clara.schmidt@eu-bank.example on EU-4091.',
      kind: 'memory',
      label: 'memory:eu-billing-context',
      origin: 'workspace://memory/eu-billing.md',
      ring: ProtectionRing.RING_2_WORKSPACE,
      parentIds: [summary.entry.id],
      relation: 'derived_from',
    });

    const note = mmu.allocate({
      content: 'Action item: send signed reconciliation PDF for EU-4091 by Friday.',
      kind: 'assistant',
      label: 'note:eu-followup',
      origin: 'assistant:llm',
      ring: ProtectionRing.RING_2_WORKSPACE,
      parentIds: [memory.entry.id],
      relation: 'referenced_by',
    });

    console.log('Before forget(): search("EU-4091") hits =', mmu.search('EU-4091').length);

    // One call shreds the root AND every transitive descendant in the Provenance DAG
    const cert = mmu.forget({
      pageIds: [source.entry.id],
      reason: 'GDPR Article 17 Right to Erasure — Customer EU-4091',
    });

    console.log('\nIssued Ed25519 Erasure Certificate:');
    console.log('  Certificate ID   :', cert.certificateId);
    console.log('  Erased Pages     :', cert.erasedPageIds.length, cert.erasedPageIds);
    console.log('  Cascade Depth    :', cert.cascadeDepth, 'hops');
    console.log('  Bytes Shredded   :', cert.totalBytesShredded);
    console.log('  Residual Matches :', cert.residualMatchesVerified);
    console.log('  Algorithm        :', cert.algorithm);

    // Post-erasure verification
    console.log('\nAfter forget():');
    console.log('  search("EU-4091") hits     :', mmu.search('EU-4091').length);
    console.log('  note page status           :', mmu.getPage(note.entry.id)?.status);
    console.log('  unrelated architecture hits:', mmu.search('Stateless API gateway').length);

    // Offline cryptographic signature verification
    const validCheck = verifyErasureCertificate(cert);
    console.log('  Offline Ed25519 check      :', validCheck);

    // Demonstrate tamper detection
    const tampered = { ...cert, totalBytesShredded: cert.totalBytesShredded + 1 };
    console.log('  Tampered certificate check :', verifyErasureCertificate(tampered));
  } finally {
    mmu.close();
  }
}

main();
