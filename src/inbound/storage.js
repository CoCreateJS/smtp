// Application supplies recipient policy and a verified durability boundary.
// DB execution alone is not evidence of durable persistence.
export function createStorage(server, { storage, database, array, authorizeRecipient, confirmDurability } = {}) {
    if (typeof server.db?.getOrganizationId !== 'function' || typeof server.db?.execute !== 'function') throw new TypeError('CoCreate DB required');
    if (![storage, database, array].every(value => typeof value === 'string' && value.length)) throw new TypeError('Explicit email storage scope required');
    if (typeof authorizeRecipient !== 'function' || typeof confirmDurability !== 'function') throw new TypeError('Recipient policy and durability confirmation required');
    async function resolve(address) {
        const host = address.slice(address.lastIndexOf('@') + 1).toLowerCase();
        let organizationId;
        try { organizationId = await server.db.getOrganizationId({ host }); }
        catch { throw new Error('Organization resolution failed'); }
        if (typeof organizationId !== 'string' || !organizationId) throw new Error('Organization resolution failed');
        return { host, organizationId };
    }
    return {
        async authorizeRecipient(address, context) {
            const scope = await resolve(address);
            // Revalidate the host mapping before writing, not just at RCPT time.
            if (await authorizeRecipient(address, { ...context, ...scope }) !== true) return false;
            return scope;
        },
        async accept(object, context) {
            if (!context?.organizationId || !Array.isArray(object?.envelope?.to) || !object.envelope.to.length) return false;
            for (const address of new Set(object.envelope.to)) {
                if (typeof address !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(address)) return false;
                const scope = await resolve(address);
                if (scope.organizationId !== context.organizationId || await authorizeRecipient(address, { ...context, ...scope, from: object.envelope.from }) !== true) return false;
            }
            const request = { execute: 'db.object.create', organizationId: context.organizationId, storage, database, array, object };
            const response = await server.db.execute(request);
            if (response?.success !== true) return false;
            return await confirmDurability(response, request) === true;
        }
    };
}
