using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Typed client of the organization routes, available when the server enables organizations.</summary>
public sealed class IdentityOrganizationClient
{
    private readonly IdentityTransport _transport;

    /// <summary>Creates the client.</summary>
    /// <param name="httpClientFactory">Factory of the identity HTTP clients.</param>
    /// <param name="options">Client settings.</param>
    public IdentityOrganizationClient(IHttpClientFactory httpClientFactory, IOptions<LyraIdentityClientOptions> options) =>
        _transport = new IdentityTransport(httpClientFactory, options);

    /// <summary>Organizations of the signed-in user, with the roles held in each.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<List<OrganizationMembership>>> ListMineAsync(CancellationToken cancellationToken = default) =>
        _transport.SendAsync<List<OrganizationMembership>>(IdentityHttpClients.Authorized, HttpMethod.Get, IdentityRoutes.Organizations, null, cancellationToken);

    /// <summary>Creates an organization; the signed-in user becomes its owner.</summary>
    /// <param name="request">Name.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<OrganizationSummary>> CreateAsync(CreateOrganizationRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<OrganizationSummary>(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.Organizations, request, cancellationToken);

    /// <summary>Members of an organization.</summary>
    /// <param name="organizationId">The organization.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<List<OrganizationMemberSummary>>> ListMembersAsync(Guid organizationId, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<List<OrganizationMemberSummary>>(IdentityHttpClients.Authorized, HttpMethod.Get, Members(organizationId), null, cancellationToken);

    /// <summary>
    /// Adds the account that uses an address to an organization, or replaces the roles of a member. The server answers the same whether
    /// or not an account uses the address: list the members to see who was added.
    /// </summary>
    /// <param name="organizationId">The organization.</param>
    /// <param name="request">Address of the user and roles given.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> AddMemberAsync(Guid organizationId, AddOrganizationMemberRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, Members(organizationId), request, cancellationToken);

    /// <summary>Removes a member from an organization.</summary>
    /// <param name="organizationId">The organization.</param>
    /// <param name="userId">The member.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> RemoveMemberAsync(Guid organizationId, Guid userId, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Delete,
            IdentityRoutes.OrganizationMember.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal)
                .Replace("{userId}", userId.ToString(), StringComparison.Ordinal), null, cancellationToken);

    private static string Members(Guid organizationId) =>
        IdentityRoutes.OrganizationMembers.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal);
}
