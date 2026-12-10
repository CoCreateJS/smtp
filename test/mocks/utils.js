// Test-only subset of the verified CoCreate Utils interface.
export const utils = {
    encodeContent({value}) { return Buffer.from(value).toString('base64'); },
    decodeContent({value, encoding, format, charset, fatal}) {
        const bytes = Buffer.from(value, encoding === 'base64' ? 'base64' : undefined);
        return format === 'text' ? new TextDecoder(charset, {fatal, ignoreBOM:true}).decode(bytes) : bytes;
    }
};
