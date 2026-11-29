using System.Collections.Concurrent;
using Yitter.IdGenerator;

namespace Tongyan.Vpn.Shared.Service.impl;

public sealed class YiteIdService(ushort workerId) : IIdService
{
    // 每个进程内同一 WorkerId 只有一个生成器；Api、Daemon 分配不同编号。
    private static readonly ConcurrentDictionary<ushort, Lazy<DefaultIdGenerator>> Generators = new();
    private readonly DefaultIdGenerator generator = Generators.GetOrAdd(workerId, id =>
        new Lazy<DefaultIdGenerator>(() => new DefaultIdGenerator(new IdGeneratorOptions(id)))).Value;
    public long NewId() => generator.NewLong();
}
