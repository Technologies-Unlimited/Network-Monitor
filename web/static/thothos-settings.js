// What the monitor and IPAM pages show is this monitor's own copy of the settings in
// ThothOS. This says how old the copy is, in words for the connection line.
function settingsAge(settings) {
    if (!settings) return '';
    const day = (at) => new Date(at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
    let text = `Settings from ${day(settings.takenAt)}, last checked ${day(settings.confirmedAt)}.`;
    if (settings.loginsDeletedAt) {
        text += ` The device logins were deleted here on ${day(settings.loginsDeletedAt)}; sign in to ThothOS again to get them back.`;
    } else if ((settings.missing || []).includes('logins')) {
        text += ' The device logins are not here; sign in to ThothOS again to get them.';
    }
    return text;
}
