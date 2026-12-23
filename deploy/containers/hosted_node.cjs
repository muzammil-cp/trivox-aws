// Only expose the assigned website port; leave other listeners untouched.
const net = require('node:net');
const assignedPort = Number(process.env.PORT);
const originalListen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
    const first = args[0];
    if (first && typeof first === 'object' && Number(first.port) === assignedPort) {
        args[0] = { ...first, host: '0.0.0.0' };
    } else if ((typeof first === 'number' || typeof first === 'string') && Number(first) === assignedPort) {
        if (typeof args[1] === 'string') args[1] = '0.0.0.0';
        else args.splice(1, 0, '0.0.0.0');
    }
    return originalListen.apply(this, args);
};
