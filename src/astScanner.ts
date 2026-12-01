import ts from 'typescript';
import { classifyAlgorithm, hasSecurityContextToken } from './catalog.js';
import type { CryptoFinding } from './types.js';

interface ConstBindings {
  strings: Map<string, string>;
  numbers: Map<string, number>;
  objects: Map<string, Map<string, string | number>>;
}

export interface AstScanResult {
  findings: CryptoFinding[];
  agilityProvidersDetected: number;
  hardcodedCallsDetected: number;
}

const PASSWORD_IDENT_REGEX = /\b(password|passwd|passphrase|pwd|pin|secret)\b/i;

const AGILITY_PROVIDER_REGEX =
  /\b(ciphersuite|cipher_suite|cryptopolicy|crypto_policy|cryptoprovider|algorithmnegotiation|supportedalgorithms|preferredkem|hybridkem|fallbackalgorithm)\b/i;

function getScriptKind(filePath: string): ts.ScriptKind {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
    return ts.ScriptKind.JS;
  }
  return ts.ScriptKind.TS;
}

function collectConstBindings(sourceFile: ts.SourceFile): ConstBindings {
  const strings = new Map<string, string>();
  const numbers = new Map<string, number>();
  const objects = new Map<string, Map<string, string | number>>();

  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const name = node.name.text;
      const init = unwrapExpression(node.initializer);

      if (ts.isStringLiteralLike(init)) {
        strings.set(name, init.text);
      } else if (ts.isNumericLiteral(init)) {
        numbers.set(name, Number(init.text));
      } else if (ts.isObjectLiteralExpression(init)) {
        const props = extractObjectLiteralScalars(init, strings, numbers);
        if (props.size > 0) objects.set(name, props);
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return { strings, numbers, objects };
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let cur = expr;
  while (
    ts.isAsExpression(cur) ||
    ts.isTypeAssertionExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isParenthesizedExpression(cur)
  ) {
    cur = cur.expression;
  }
  return cur;
}

function resolveString(expr: ts.Expression | undefined, env: ConstBindings): { value?: string; isLiteral: boolean } {
  if (!expr) return { isLiteral: false };
  const inner = unwrapExpression(expr);
  if (ts.isStringLiteralLike(inner)) return { value: inner.text, isLiteral: true };
  if (ts.isIdentifier(inner)) {
    const bound = env.strings.get(inner.text);
    if (bound !== undefined) return { value: bound, isLiteral: true };
  }
  return { isLiteral: false };
}

function resolveNumber(expr: ts.Expression | undefined, env: ConstBindings): number | undefined {
  if (!expr) return undefined;
  const inner = unwrapExpression(expr);
  if (ts.isNumericLiteral(inner)) return Number(inner.text);
  if (ts.isIdentifier(inner)) return env.numbers.get(inner.text);
  return undefined;
}

function extractObjectLiteralScalars(
  obj: ts.ObjectLiteralExpression,
  strings: Map<string, string>,
  numbers: Map<string, number>
): Map<string, string | number> {
  const props = new Map<string, string | number>();
  for (const prop of obj.properties) {
    if (!ts.isPropertyAssignment(prop)) continue;
    const key = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : undefined;
    if (!key) continue;
    const val = unwrapExpression(prop.initializer);
    if (ts.isStringLiteralLike(val)) props.set(key, val.text);
    else if (ts.isNumericLiteral(val)) props.set(key, Number(val.text));
    else if (ts.isIdentifier(val)) {
      if (strings.has(val.text)) props.set(key, strings.get(val.text)!);
      else if (numbers.has(val.text)) props.set(key, numbers.get(val.text)!);
    } else if (ts.isObjectLiteralExpression(val)) {
      // Flatten one nested level like { hash: { name: 'SHA-256' } }
      for (const nested of val.properties) {
        if (!ts.isPropertyAssignment(nested)) continue;
        const nKey = ts.isIdentifier(nested.name) || ts.isStringLiteral(nested.name) ? nested.name.text : undefined;
        const nVal = unwrapExpression(nested.initializer);
        if (nKey && ts.isStringLiteralLike(nVal)) {
          props.set(`${key}.${nKey}`, nVal.text);
        }
      }
    }
  }
  return props;
}

function resolveObjectProps(
  expr: ts.Expression | undefined,
  env: ConstBindings
): Map<string, string | number> | undefined {
  if (!expr) return undefined;
  const inner = unwrapExpression(expr);
  if (ts.isObjectLiteralExpression(inner)) {
    return extractObjectLiteralScalars(inner, env.strings, env.numbers);
  }
  if (ts.isIdentifier(inner)) {
    return env.objects.get(inner.text);
  }
  return undefined;
}

function resolveArrayStrings(expr: ts.Expression | undefined, env: ConstBindings): string[] {
  if (!expr) return [];
  const inner = unwrapExpression(expr);
  if (!ts.isArrayLiteralExpression(inner)) return [];
  const out: string[] = [];
  for (const el of inner.elements) {
    const s = resolveString(el, env);
    if (s.value) out.push(s.value);
  }
  return out;
}

function isStaticByteLiteral(expr: ts.Expression | undefined, env: ConstBindings): boolean {
  if (!expr) return false;
  const inner = unwrapExpression(expr);
  if (ts.isStringLiteralLike(inner)) return true;
  if (ts.isIdentifier(inner) && env.strings.has(inner.text)) return true;
  if (ts.isCallExpression(inner)) {
    const calleeName = getCalleeLeafName(inner.expression);
    if (calleeName === 'from' && inner.arguments.length > 0) {
      const first = unwrapExpression(inner.arguments[0]);
      if (ts.isStringLiteralLike(first) || ts.isArrayLiteralExpression(first)) return true;
      if (ts.isIdentifier(first) && env.strings.has(first.text)) return true;
    }
    if (calleeName === 'alloc' && inner.arguments.length >= 1) {
      const first = unwrapExpression(inner.arguments[0]);
      if (ts.isNumericLiteral(first) && inner.arguments.length <= 2) {
        // Buffer.alloc(16) or Buffer.alloc(16, 0) produces an all-zero static IV/salt!
        return true;
      }
    }
  }
  if (ts.isNewExpression(inner) && inner.arguments && inner.arguments.length > 0) {
    const first = unwrapExpression(inner.arguments[0]);
    if (ts.isArrayLiteralExpression(first)) return true;
  }
  return false;
}

function getCalleeText(expr: ts.Expression): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    return `${getCalleeText(expr.expression)}.${expr.name.text}`;
  }
  return '';
}

function getCalleeLeafName(expr: ts.Expression): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  return '';
}

function getEnclosingContextNames(node: ts.Node): string[] {
  const names: string[] = [];
  let cur: ts.Node | undefined = node;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) names.push(cur.name.text);
    else if (ts.isMethodDeclaration(cur) && ts.isIdentifier(cur.name)) names.push(cur.name.text);
    else if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) names.push(cur.name.text);
    else if (ts.isPropertyAssignment(cur) && ts.isIdentifier(cur.name)) names.push(cur.name.text);
    else if (ts.isBinaryExpression(cur) && cur.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      names.push(cur.left.getText());
    }
    cur = cur.parent;
  }
  return names;
}

function lineCol(sourceFile: ts.SourceFile, node: ts.Node): { line: number; column: number; snippet: string } {
  const start = node.getStart(sourceFile);
  const lc = sourceFile.getLineAndCharacterOfPosition(start);
  const fullLines = sourceFile.text.split(/\r?\n/);
  const snippet = (fullLines[lc.line] || '').trim().slice(0, 140);
  return { line: lc.line + 1, column: lc.character + 1, snippet };
}

function hasAgilityAbstraction(sourceFile: ts.SourceFile, content: string): number {
  let count = 0;
  if (AGILITY_PROVIDER_REGEX.test(content)) count++;

  const visit = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) {
      const params = node.parameters.map((p) => p.name.getText(sourceFile).toLowerCase());
      if (params.some((p) => p.includes('alg') || p.includes('suite') || p.includes('policy'))) {
        count++;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return count;
}

function checkPasswordHashChain(call: ts.CallExpression, sourceFile: ts.SourceFile): boolean {
  let parent = call.parent;
  while (parent) {
    if (ts.isPropertyAccessExpression(parent) && parent.name.text === 'update' && ts.isCallExpression(parent.parent)) {
      const updateCall = parent.parent;
      const argText = updateCall.arguments[0]?.getText(sourceFile) || '';
      if (PASSWORD_IDENT_REGEX.test(argText)) return true;
    }
    if (ts.isCallExpression(parent) || ts.isPropertyAccessExpression(parent)) {
      parent = parent.parent;
    } else {
      break;
    }
  }
  return false;
}

/**
 * Scans TypeScript/JavaScript source code using the TypeScript Compiler AST.
 */
export function scanTypeScriptAst(relPath: string, content: string): AstScanResult {
  const sourceFile = ts.createSourceFile(
    relPath,
    content,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(relPath)
  );
  const env = collectConstBindings(sourceFile);
  const agilityProvidersDetected = hasAgilityAbstraction(sourceFile, content);
  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();
  let hardcodedCallsDetected = 0;

  const pushFinding = (f: Omit<CryptoFinding, 'id'>) => {
    const key = `${f.ruleId}:${f.file}:${f.line}:${f.algorithm}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ id: key, ...f });
  };

  // Detect @noble/post-quantum or hybrid PQC imports
  const visitImportsAndCalls = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text;
      if (mod.includes('post-quantum') || mod === 'mlkem' || mod.includes('liboqs')) {
        const namedText = node.importClause?.getText(sourceFile) || mod;
        const { line, column, snippet } = lineCol(sourceFile, node);
        const cls = classifyAlgorithm(
          namedText.toLowerCase().includes('slh') ? 'SLH-DSA' : 'ML-KEM-768'
        );
        pushFinding({
          ruleId: cls.ruleId,
          algorithm: cls.algorithm,
          primitive: cls.primitive,
          oid: cls.oid,
          keySizeBits: cls.keySizeBits,
          category: cls.category,
          risk: cls.risk,
          quantumExposure: cls.quantumExposure,
          hndlUrgency: cls.hndlUrgency,
          agilityIssue: false,
          file: relPath,
          line,
          column,
          snippet,
          evidence: `Post-quantum module import "${mod}" (${namedText}).`,
          remediation: cls.remediation,
          sourceKind: 'ast-ts',
          assetType: 'algorithm',
        });
      }
    }

    if (ts.isCallExpression(node)) {
      const callee = getCalleeText(node.expression);
      const leaf = getCalleeLeafName(node.expression);
      const { line, column, snippet } = lineCol(sourceFile, node);

      // 1. Weak Math.random() in security contexts
      if (callee === 'Math.random') {
        const contexts = getEnclosingContextNames(node);
        const joined = `${contexts.join(' ')} ${snippet}`;
        if (hasSecurityContextToken(joined)) {
          pushFinding({
            ruleId: 'CB-PRNG-WEAK-SECURITY',
            algorithm: 'Math.random()',
            primitive: 'prng',
            category: 'prng',
            risk: 'CRITICAL',
            quantumExposure: 'BROKEN_CLASSICAL',
            hndlUrgency: 'IMMEDIATE',
            agilityIssue: false,
            file: relPath,
            line,
            column,
            snippet,
            evidence: `Non-cryptographic PRNG Math.random() used in security-sensitive context (${contexts.slice(0, 2).join(' -> ') || 'assignment'}).`,
            remediation: 'Use crypto.randomBytes(), crypto.randomUUID(), or crypto.getRandomValues() for security tokens, OTPs, IVs, and salts.',
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
      }

      // 2. node:crypto createHash / createHmac / hash
      if (leaf === 'createHash' || leaf === 'createHmac' || callee === 'crypto.hash') {
        const alg = resolveString(node.arguments[0], env);
        if (alg.value) {
          hardcodedCallsDetected++;
          const cls = classifyAlgorithm(alg.value, { context: 'hash' });
          const isPwdHash = checkPasswordHashChain(node, sourceFile);
          if (isPwdHash) {
            pushFinding({
              ruleId: 'CB-PASSWORD-NO-KDF',
              algorithm: `${cls.algorithm}-PASSWORD-HASH`,
              primitive: 'hash',
              category: 'kdf',
              risk: 'CRITICAL',
              quantumExposure: 'BROKEN_CLASSICAL',
              hndlUrgency: 'IMMEDIATE',
              agilityIssue: false,
              file: relPath,
              line,
              column,
              snippet,
              evidence: `Fast unstretched hash ${leaf}("${alg.value}") applied directly to password/secret material.`,
              remediation: 'Use Argon2id or scrypt/PBKDF2 (>= 600k iterations) with a unique random per-record salt instead of a raw hash.',
              sourceKind: 'ast-ts',
              assetType: 'algorithm',
            });
          } else {
            pushFinding({
              ruleId: cls.ruleId,
              algorithm: cls.algorithm,
              primitive: cls.primitive,
              category: leaf === 'createHmac' ? 'mac' : cls.category,
              risk: cls.risk,
              quantumExposure: cls.quantumExposure,
              hndlUrgency: cls.hndlUrgency,
              agilityIssue: agilityProvidersDetected === 0 && cls.risk !== 'SAFE',
              file: relPath,
              line,
              column,
              snippet,
              evidence: `${callee}("${alg.value}") detected via TS AST.`,
              remediation: cls.remediation,
              sourceKind: 'ast-ts',
              assetType: 'algorithm',
            });
          }
        }
      }

      // 3. Deprecated createCipher / createDecipher (no IV, MD5 key derivation)
      if (leaf === 'createCipher' || leaf === 'createDecipher') {
        const alg = resolveString(node.arguments[0], env);
        pushFinding({
          ruleId: 'CB-CIPHER-DEPRECATED-NO-IV',
          algorithm: alg.value ? `${alg.value.toUpperCase()} (createCipher)` : 'createCipher (EVP_BytesToKey)',
          primitive: 'block-cipher',
          category: 'cipher',
          risk: 'CRITICAL',
          quantumExposure: 'BROKEN_CLASSICAL',
          hndlUrgency: 'IMMEDIATE',
          agilityIssue: true,
          file: relPath,
          line,
          column,
          snippet,
          evidence: `Deprecated ${callee}() derives keys via MD5 without salt/IV and is removed/insecure in modern Node.js.`,
          remediation: 'Replace with crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12)) and authenticate ciphertexts.',
          sourceKind: 'ast-ts',
          assetType: 'algorithm',
        });
      }

      // 4. createCipheriv / createDecipheriv
      if (leaf === 'createCipheriv' || leaf === 'createDecipheriv') {
        const alg = resolveString(node.arguments[0], env);
        if (alg.value) {
          hardcodedCallsDetected++;
          const cls = classifyAlgorithm(alg.value, { context: 'cipher' });
          pushFinding({
            ruleId: cls.ruleId,
            algorithm: cls.algorithm,
            primitive: cls.primitive,
            keySizeBits: cls.keySizeBits,
            mode: cls.mode,
            category: 'cipher',
            risk: cls.risk,
            quantumExposure: cls.quantumExposure,
            hndlUrgency: cls.hndlUrgency,
            agilityIssue: agilityProvidersDetected === 0 && cls.risk !== 'SAFE',
            file: relPath,
            line,
            column,
            snippet,
            evidence: `${callee}("${alg.value}") cipher call detected.`,
            remediation: cls.remediation,
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
        if (leaf === 'createCipheriv' && isStaticByteLiteral(node.arguments[2], env)) {
          pushFinding({
            ruleId: 'CB-STATIC-IV',
            algorithm: 'STATIC-IV',
            primitive: 'block-cipher',
            category: 'cipher',
            risk: 'CRITICAL',
            quantumExposure: 'BROKEN_CLASSICAL',
            hndlUrgency: 'IMMEDIATE',
            agilityIssue: false,
            file: relPath,
            line,
            column,
            snippet,
            evidence: `Hardcoded/zero static IV passed to ${callee}(), breaking semantic security / GCM nonce uniqueness.`,
            remediation: 'Generate a fresh cryptographic random IV/nonce per encryption operation using crypto.randomBytes(12) (GCM) or 16 (CBC).',
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
      }

      // 5. generateKeyPair / generateKeyPairSync
      if (leaf === 'generateKeyPair' || leaf === 'generateKeyPairSync') {
        const typeArg = resolveString(node.arguments[0], env);
        const opts = resolveObjectProps(node.arguments[1], env);
        const modLen = opts?.get('modulusLength');
        const curve = opts?.get('namedCurve');
        const algoInput =
          typeof curve === 'string'
            ? curve
            : typeArg.value || 'RSA';
        if (typeArg.value) {
          hardcodedCallsDetected++;
          const cls = classifyAlgorithm(algoInput, {
            keySizeBits: typeof modLen === 'number' ? modLen : undefined,
            context: algoInput.toLowerCase().includes('x25519') ? 'kex' : 'sig',
          });
          pushFinding({
            ruleId: cls.ruleId,
            algorithm: cls.algorithm,
            primitive: cls.primitive,
            oid: cls.oid,
            keySizeBits: cls.keySizeBits,
            category: cls.category,
            risk: cls.risk,
            quantumExposure: cls.quantumExposure,
            hndlUrgency: cls.hndlUrgency,
            agilityIssue: agilityProvidersDetected === 0 && cls.risk !== 'SAFE',
            file: relPath,
            line,
            column,
            snippet,
            evidence: `${callee}("${typeArg.value}"${modLen ? `, modulusLength=${modLen}` : ''}${curve ? `, namedCurve="${curve}"` : ''}).`,
            remediation: cls.remediation,
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
      }

      // 6. ECDH / DH key exchange
      if (leaf === 'createECDH' || leaf === 'createDiffieHellman' || leaf === 'diffieHellman') {
        const arg = resolveString(node.arguments[0], env);
        const modLen = resolveNumber(node.arguments[0], env);
        const algoName = arg.value || (leaf === 'createECDH' ? 'ECDH' : 'DH');
        hardcodedCallsDetected++;
        const cls = classifyAlgorithm(algoName, { keySizeBits: modLen, context: 'kex' });
        pushFinding({
          ruleId: cls.ruleId,
          algorithm: cls.algorithm,
          primitive: 'key-exchange',
          keySizeBits: cls.keySizeBits,
          category: 'key-exchange',
          risk: cls.risk === 'MEDIUM' ? 'HIGH' : cls.risk,
          quantumExposure: 'SHOR_VULNERABLE_KEX',
          hndlUrgency: 'HIGH',
          agilityIssue: agilityProvidersDetected === 0,
          file: relPath,
          line,
          column,
          snippet,
          evidence: `Classical key exchange ${callee}(${arg.value ? `"${arg.value}"` : modLen ?? ''}) is vulnerable to Shor HNDL attacks.`,
          remediation: 'Adopt hybrid X25519MLKEM768 key exchange behind an agile key-agreement interface.',
          sourceKind: 'ast-ts',
          assetType: 'algorithm',
        });
      }

      // 7. KDFs: pbkdf2 / scrypt
      if (leaf === 'pbkdf2' || leaf === 'pbkdf2Sync' || leaf === 'scrypt' || leaf === 'scryptSync') {
        const isPbkdf2 = leaf.startsWith('pbkdf2');
        const saltArg = node.arguments[1];
        if (isStaticByteLiteral(saltArg, env)) {
          pushFinding({
            ruleId: 'CB-KDF-STATIC-SALT',
            algorithm: isPbkdf2 ? 'PBKDF2' : 'scrypt',
            primitive: 'kdf',
            category: 'kdf',
            risk: 'HIGH',
            quantumExposure: 'BROKEN_CLASSICAL',
            hndlUrgency: 'IMMEDIATE',
            agilityIssue: false,
            file: relPath,
            line,
            column,
            snippet,
            evidence: `${callee}() called with a static literal salt, enabling precomputed rainbow-table attacks.`,
            remediation: 'Generate a unique >= 16-byte random salt per credential via crypto.randomBytes(16).',
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
        if (isPbkdf2) {
          const iterations = resolveNumber(node.arguments[2], env);
          const digest = resolveString(node.arguments[4], env);
          if (digest.value && /^(md5|sha1|sha-1)$/i.test(digest.value)) {
            const cls = classifyAlgorithm(digest.value);
            pushFinding({
              ruleId: cls.ruleId,
              algorithm: `PBKDF2-${cls.algorithm}`,
              primitive: 'kdf',
              category: 'kdf',
              risk: 'HIGH',
              quantumExposure: 'BROKEN_CLASSICAL',
              hndlUrgency: 'IMMEDIATE',
              agilityIssue: false,
              file: relPath,
              line,
              column,
              snippet,
              evidence: `PBKDF2 configured with deprecated digest "${digest.value}".`,
              remediation: 'Upgrade PBKDF2 digest to sha256/sha512 (>= 600,000 iterations) or migrate to Argon2id.',
              sourceKind: 'ast-ts',
              assetType: 'algorithm',
            });
          } else if (iterations !== undefined && iterations < 100_000) {
            pushFinding({
              ruleId: 'CB-KDF-WEAK-ITERATIONS',
              algorithm: 'PBKDF2',
              primitive: 'kdf',
              category: 'kdf',
              risk: 'HIGH',
              quantumExposure: 'BROKEN_CLASSICAL',
              hndlUrgency: 'MODERATE',
              agilityIssue: false,
              file: relPath,
              line,
              column,
              snippet,
              evidence: `PBKDF2 iteration count (${iterations}) is below OWASP recommended minimums.`,
              remediation: 'Increase PBKDF2 iterations to >= 600,000 (SHA-256) or migrate to Argon2id.',
              sourceKind: 'ast-ts',
              assetType: 'algorithm',
            });
          }
        }
      }

      // 8. WebCrypto crypto.subtle.*
      if (callee.includes('subtle.')) {
        const firstStr = resolveString(node.arguments[0], env);
        const firstObj = resolveObjectProps(node.arguments[0], env);
        const thirdObj = resolveObjectProps(node.arguments[2], env);
        const algObj = firstObj || thirdObj;
        const algNameProp = typeof algObj?.get('name') === 'string' ? String(algObj.get('name')) : '';
        const rawAlg =
          firstStr.value ||
          (typeof algObj?.get('namedCurve') === 'string'
            ? String(algObj.get('namedCurve'))
            : algNameProp || undefined);
        if (rawAlg) {
          const modLen = typeof algObj?.get('modulusLength') === 'number' ? Number(algObj.get('modulusLength')) : undefined;
          const lengthBits = typeof algObj?.get('length') === 'number' ? Number(algObj.get('length')) : undefined;
          const fullName =
            rawAlg.toUpperCase() === 'AES-GCM' && lengthBits
              ? `aes-${lengthBits}-gcm`
              : rawAlg;
          const isKex =
            algNameProp.toLowerCase().includes('ecdh') ||
            algNameProp.toLowerCase().includes('rsa-oaep') ||
            rawAlg.toLowerCase().includes('ecdh');
          const cls = classifyAlgorithm(fullName, {
            keySizeBits: modLen ?? lengthBits,
            context: isKex ? 'kex' : undefined,
          });
          pushFinding({
            ruleId: cls.ruleId,
            algorithm: cls.algorithm,
            primitive: cls.primitive,
            keySizeBits: cls.keySizeBits,
            category: cls.category,
            risk: cls.risk,
            quantumExposure: cls.quantumExposure,
            hndlUrgency: cls.hndlUrgency,
            agilityIssue: agilityProvidersDetected === 0 && cls.risk !== 'SAFE',
            file: relPath,
            line,
            column,
            snippet,
            evidence: `WebCrypto ${callee}() using ${cls.algorithm}.`,
            remediation: cls.remediation,
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
      }

      // 9. JWT sign / verify / setProtectedHeader
      if (callee === 'jwt.sign' || callee === 'jwt.verify' || leaf === 'setProtectedHeader') {
        const optsExpr = callee === 'jwt.sign' || callee === 'jwt.verify' ? node.arguments[2] : node.arguments[0];
        const opts = resolveObjectProps(optsExpr, env);
        const alg = opts?.get('algorithm') ?? opts?.get('alg');
        if (typeof alg === 'string') {
          hardcodedCallsDetected++;
          const cls = classifyAlgorithm(alg, { context: 'jwt' });
          pushFinding({
            ruleId: cls.ruleId,
            algorithm: cls.algorithm,
            primitive: cls.primitive,
            category: 'jwt',
            risk: cls.risk,
            quantumExposure: cls.quantumExposure,
            hndlUrgency: cls.hndlUrgency,
            agilityIssue: agilityProvidersDetected === 0 && cls.risk !== 'SAFE',
            file: relPath,
            line,
            column,
            snippet,
            evidence: `${callee}() specifies JWT algorithm "${alg}".`,
            remediation: cls.remediation,
            sourceKind: 'ast-ts',
            assetType: 'algorithm',
          });
        }
        if (callee === 'jwt.verify' && node.arguments.length >= 3) {
          const verifyOptsExpr = unwrapExpression(node.arguments[2]);
          if (ts.isObjectLiteralExpression(verifyOptsExpr)) {
            const algsProp = verifyOptsExpr.properties.find(
              (p) => ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'algorithms'
            );
            if (algsProp && ts.isPropertyAssignment(algsProp)) {
              const algs = resolveArrayStrings(algsProp.initializer, env);
              for (const a of algs) {
                const cls = classifyAlgorithm(a, { context: 'jwt' });
                pushFinding({
                  ruleId: cls.ruleId,
                  algorithm: cls.algorithm,
                  primitive: cls.primitive,
                  category: 'jwt',
                  risk: cls.risk,
                  quantumExposure: cls.quantumExposure,
                  hndlUrgency: cls.hndlUrgency,
                  agilityIssue: false,
                  file: relPath,
                  line,
                  column,
                  snippet,
                  evidence: `jwt.verify() allowlist contains "${a}".`,
                  remediation: cls.remediation,
                  sourceKind: 'ast-ts',
                  assetType: 'algorithm',
                });
              }
            }
          }
        }
        if (callee === 'jwt.sign') {
          const secret = resolveString(node.arguments[1], env);
          if (secret.isLiteral && secret.value !== undefined && secret.value.length < 32) {
            pushFinding({
              ruleId: 'CB-JWT-WEAK-SECRET',
              algorithm: 'JWT-HARDCODED-SECRET',
              primitive: 'mac',
              category: 'jwt',
              risk: 'CRITICAL',
              quantumExposure: 'BROKEN_CLASSICAL',
              hndlUrgency: 'IMMEDIATE',
              agilityIssue: false,
              file: relPath,
              line,
              column,
              snippet,
              evidence: `jwt.sign() uses a hardcoded short literal secret (${secret.value.length} chars).`,
              remediation: 'Load >= 256-bit high-entropy signing keys from environment/KMS, never hardcoded in source.',
              sourceKind: 'ast-ts',
              assetType: 'related-crypto-material',
            });
          }
        }
      }

      // 10. Direct PQC helper calls (e.g. ml_kem768.encapsulate, ml_dsa65.sign, slh_dsa_sha2_128f.sign)
      const pqcCallMatch = callee.match(
        /\b(ml_kem\d+|ml_dsa\d+|slh_dsa[_a-z0-9]+|x25519mlkem768)\b/i
      );
      if (pqcCallMatch) {
        const cls = classifyAlgorithm(pqcCallMatch[1].replace(/_/g, '-'));
        pushFinding({
          ruleId: cls.ruleId,
          algorithm: cls.algorithm,
          primitive: cls.primitive,
          oid: cls.oid,
          keySizeBits: cls.keySizeBits,
          category: cls.category,
          risk: cls.risk,
          quantumExposure: cls.quantumExposure,
          hndlUrgency: cls.hndlUrgency,
          agilityIssue: agilityProvidersDetected === 0 && cls.quantumExposure === 'LATTICE_EXPOSED',
          file: relPath,
          line,
          column,
          snippet,
          evidence: `Post-quantum primitive call ${callee}() detected.`,
          remediation: cls.remediation,
          sourceKind: 'ast-ts',
          assetType: 'algorithm',
        });
      }
    }

    ts.forEachChild(node, visitImportsAndCalls);
  };

  visitImportsAndCalls(sourceFile);

  // Flag concentrated hardcoded non-agile crypto calls if >1 risky hardcoded calls and zero policy abstraction
  const nonSafeHardcoded = findings.filter((f) => f.agilityIssue).length;
  if (nonSafeHardcoded >= 2 && agilityProvidersDetected === 0) {
    pushFinding({
      ruleId: 'CB-AGILITY-MISSING-PROVIDER',
      algorithm: 'HARDCODED-CRYPTO-POLICY',
      primitive: 'agility',
      category: 'asymmetric',
      risk: 'MEDIUM',
      quantumExposure: 'NON_AGILE',
      hndlUrgency: 'MODERATE',
      agilityIssue: true,
      file: relPath,
      line: 1,
      evidence: `${nonSafeHardcoded} hardcoded cryptographic algorithm call(s) found without centralized cipher-suite negotiation or policy abstraction.`,
      remediation: 'Extract algorithm selection into a centralized cryptoPolicy / cipherSuite provider so RSA, ECC, or Lattice schemes can rotate cleanly via configuration.',
      sourceKind: 'ast-ts',
      assetType: 'algorithm',
    });
  }

  return {
    findings,
    agilityProvidersDetected,
    hardcodedCallsDetected,
  };
}
