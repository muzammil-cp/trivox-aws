const net = require('node:net');
const assert = require('node:assert/strict');
const reserve = net.createServer();
reserve.listen(0, '127.0.0.1', () => {
    process.env.PORT = String(reserve.address().port);
    reserve.close(() => {
        require('../deploy/containers/hosted_node.cjs');
        const site = net.createServer();
        site.listen(Number(process.env.PORT), '127.0.0.1', () => {
            assert.equal(site.address().address, '0.0.0.0');
            site.close(() => {
                const unrelated = net.createServer();
                unrelated.listen(0, '127.0.0.1', () => {
                    assert.equal(unrelated.address().address, '127.0.0.1');
                    unrelated.close();
                    console.log('PASS: assigned Node port exposed, other port unchanged');
                });
            });
        });
    });
});
