import { KeyManagementServiceClient } from '@google-cloud/kms';
import { MLDSA65PublicKey } from '@socialproof/myso/keypairs/mldsa65';
import { messageWithIntent, toSerializedSignature } from '@socialproof/myso/cryptography';
import { blake2b } from '@noble/hashes/blake2.js';

/** The only Cloud KMS algorithm whose signatures MySo accepts as ML-DSA-65: pure ML-DSA, empty context. */
const ML_DSA_65_ALGORITHM = 'PQ_SIGN_ML_DSA_65';

let gcpKmsClient: KeyManagementServiceClient | null = null;
const publicKeyCache = new Map<string, MLDSA65PublicKey>();

function createGCPKMSClient(): KeyManagementServiceClient {
    if (gcpKmsClient) {
        return gcpKmsClient;
    }

    // Base64 JSON credentials (Railway), then a key file (local), then default credentials.
    if (process.env.GOOGLE_APPLICATION_CREDENTIALS_JSON) {
        try {
            const credentialsJson = Buffer.from(process.env.GOOGLE_APPLICATION_CREDENTIALS_JSON, 'base64').toString('utf-8');
            const credentials = JSON.parse(credentialsJson);
            gcpKmsClient = new KeyManagementServiceClient({
                credentials,
                projectId: credentials.project_id,
            });
        } catch (error) {
            throw new Error(`Invalid GOOGLE_APPLICATION_CREDENTIALS_JSON format: ${error instanceof Error ? error.message : 'Unknown error'}`);
        }
    } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
        gcpKmsClient = new KeyManagementServiceClient({
            keyFilename: process.env.GOOGLE_APPLICATION_CREDENTIALS,
        });
    } else {
        gcpKmsClient = new KeyManagementServiceClient();
    }

    return gcpKmsClient;
}

function toBytes(value: Uint8Array | string | null | undefined): Uint8Array | undefined {
    if (value == null) return undefined;
    return value instanceof Uint8Array ? value : new Uint8Array(Buffer.from(value, 'base64'));
}

export async function getPublicKey(keyPath: string): Promise<MLDSA65PublicKey | undefined> {
    const cached = publicKeyCache.get(keyPath);
    if (cached) {
        return cached;
    }

    try {
        // PQC keys have no PEM form: Cloud KMS returns them only in the requested NIST_PQC format,
        // which for ML-DSA-65 is the raw 1952-byte FIPS 204 public key.
        const [response] = await createGCPKMSClient().getPublicKey({
            name: keyPath,
            publicKeyFormat: 'NIST_PQC',
        });

        if (response.algorithm !== ML_DSA_65_ALGORITHM) {
            throw new Error(`KMS key algorithm is ${response.algorithm}, expected ${ML_DSA_65_ALGORITHM}`);
        }

        const raw = toBytes(response.publicKey?.data);
        if (!raw) {
            throw new Error('KMS returned no public key bytes');
        }

        const publicKey = new MLDSA65PublicKey(raw);
        publicKeyCache.set(keyPath, publicKey);
        console.log(`ML-DSA-65 public key loaded for ${keyPath}: ${publicKey.toMySoAddress()}`);
        return publicKey;
    } catch (error) {
        console.error('Error retrieving public key from GCP KMS:', error instanceof Error ? error.message : error);
        return undefined;
    }
}

/**
 * Signs MySo transaction bytes with the KMS ML-DSA-65 key and returns the serialized MySo signature
 * (`0x07 || signature || public key`, base64).
 *
 * MySo signs the 32-byte blake2b digest of the intent message. That digest is the message given to
 * KMS as `data`: ML-DSA signs the message itself, so `digest` (a pre-hash request) is not used.
 */
export async function signAndVerify(txBytes: Uint8Array, keyPath: string): Promise<string | undefined> {
    const startTime = Date.now();

    const publicKey = await getPublicKey(keyPath);
    if (!publicKey) {
        return undefined;
    }

    const digest = blake2b(messageWithIntent('TransactionData', txBytes), { dkLen: 32 });
    const client = createGCPKMSClient();
    const maxRetries = 3;
    let lastError: Error | null = null;

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
            const timeout = new Promise<never>((_, reject) => {
                setTimeout(() => reject(new Error('GCP KMS signing timeout after 15 seconds')), 15000);
            });
            const [response] = await Promise.race([
                client.asymmetricSign({ name: keyPath, data: digest }),
                timeout,
            ]);

            const signature = toBytes(response.signature);
            if (!signature) {
                throw new Error('No signature returned from KMS');
            }

            // Never hand the gas station a signature the chain would reject.
            if (!(await publicKey.verify(digest, signature))) {
                throw new Error('KMS signature does not verify against the ML-DSA-65 public key');
            }

            const serialized = toSerializedSignature({
                signature,
                signatureScheme: 'MLDSA65',
                publicKey,
            });
            console.log(`Signature created in ${Date.now() - startTime}ms`);
            return serialized;
        } catch (error) {
            lastError = error as Error;
            console.error(`GCP KMS signing attempt ${attempt} failed:`, lastError.message);

            if (attempt < maxRetries) {
                const delay = Math.min(2000 * 2 ** (attempt - 1), 10000) + Math.random() * 2000;
                await new Promise((resolve) => setTimeout(resolve, delay));
            }
        }
    }

    console.error(`All ${maxRetries} KMS signing attempts failed. Last error:`, lastError?.message);
    return undefined;
}
