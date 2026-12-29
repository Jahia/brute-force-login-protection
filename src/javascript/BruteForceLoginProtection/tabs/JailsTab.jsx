import React, {useState} from 'react';
import {useMutation, useQuery} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import {Button, Loader, Paper, Typography} from '@jahia/moonstone';
import styles from '../BruteForceLoginProtection.module.scss';
import {DELETE_JAIL, GET_JAILS, SAVE_JAIL} from '../BruteForceLoginProtection.gql';
import {ConfirmDialog} from '../ConfirmDialog';
import {StatusAlerts} from './StatusAlerts';
import {formatDuration, useTransientStatus} from './useTransientStatus';

const EMPTY_FORM = {
    name: '',
    enabled: true,
    maxRetry: 6,
    findTimeSeconds: 600,
    banTimeSeconds: 3600,
    isNew: true
};

export const JailsTab = () => {
    const {t} = useTranslation('brute-force-login-protection');
    const [status, setStatus] = useTransientStatus();
    const [editingForm, setEditingForm] = useState(null);
    const [nameError, setNameError] = useState('');
    const [fieldErrors, setFieldErrors] = useState({}); // {maxRetry, findTimeSeconds, banTimeSeconds}
    const [confirmDelete, setConfirmDelete] = useState(null); // Jail name to delete

    const {data, loading} = useQuery(GET_JAILS, {fetchPolicy: 'network-only'});
    const [saveJail, {loading: saving}] = useMutation(SAVE_JAIL, {
        refetchQueries: ['GetJails']
    });
    const [deleteJail, {loading: deleting}] = useMutation(DELETE_JAIL, {
        refetchQueries: ['GetJails']
    });

    const handleSave = async e => {
        e.preventDefault();
        setNameError('');
        setFieldErrors({});
        // F-05: surface jail-name validation error
        if (!editingForm.name.trim()) {
            setNameError(t('jails.nameRequired'));
            return;
        }

        // F-08: JS-side bounds validation for the numeric thresholds
        const maxRetry = Number.parseInt(editingForm.maxRetry, 10);
        const findTimeSeconds = Number.parseInt(editingForm.findTimeSeconds, 10);
        const banTimeSeconds = Number.parseInt(editingForm.banTimeSeconds, 10);
        const nextErrors = {};
        if (!Number.isInteger(maxRetry) || maxRetry < 1) {
            nextErrors.maxRetry = t('jails.maxRetryInvalid');
        }

        if (!Number.isInteger(findTimeSeconds) || findTimeSeconds < 1) {
            nextErrors.findTimeSeconds = t('jails.findTimeSecondsInvalid');
        }

        if (!Number.isInteger(banTimeSeconds) || banTimeSeconds < 1) {
            nextErrors.banTimeSeconds = t('jails.banTimeSecondsInvalid');
        }

        if (Object.keys(nextErrors).length > 0) {
            setFieldErrors(nextErrors);
            return;
        }

        try {
            const result = await saveJail({
                variables: {
                    name: editingForm.name.trim(),
                    enabled: editingForm.enabled,
                    maxRetry,
                    findTimeSeconds,
                    banTimeSeconds
                }
            });
            if (result.data?.bruteForceLoginProtection?.saveJail) {
                setStatus('success');
                setEditingForm(null);
            } else {
                setStatus('error');
            }
        } catch (err) {
            console.error('Failed to save jail:', err);
            setStatus('error');
        }
    };

    // F-19/F-30: replaced window.confirm with ConfirmDialog
    const handleDeleteRequest = name => {
        setConfirmDelete(name);
    };

    const handleDeleteConfirm = async () => {
        const name = confirmDelete;
        setConfirmDelete(null);
        try {
            const result = await deleteJail({variables: {name}});
            setStatus(result.data?.bruteForceLoginProtection?.deleteJail ? 'success' : 'error');
        } catch (err) {
            console.error('Failed to delete jail:', err);
            setStatus('error');
        }
    };

    const handleDeleteCancel = () => {
        setConfirmDelete(null);
    };

    if (loading) {
        return (
            <div aria-busy="true" aria-live="polite" className={styles.bflp_loading}>
                <Loader size="big"/>
                <span className={styles.bflp_sr_only}>{t('label.loading')}</span>
            </div>
        );
    }

    const jails = data?.bruteForceLoginProtection?.jails || [];

    return (
        <Paper className={`${styles.bflp_card} ${styles.bflp_tabPanel}`}>
            <div className={styles.bflp_sectionHeader}>
                <h3>{t('jails.title')}</h3>
                {!editingForm && (
                    <Button
                        label={t('jails.addJail')}
                        size="big"
                        onClick={() => setEditingForm({...EMPTY_FORM})}
                    />
                )}
            </div>
            <Typography className={styles.bflp_description}>{t('jails.description')}</Typography>

            {/* F-22/F-25/F-26: pre-rendered live regions */}
            <StatusAlerts status={status}/>

            {editingForm && (
                /* F-09: fieldset/legend grouping for the jail form */
                <form aria-label={t('jails.formTitle')} className={styles.bflp_addJailForm} onSubmit={handleSave}>
                    <fieldset className={styles.bflp_fieldset}>
                        <legend className={styles.bflp_fieldsetLegend}>{t('jails.identityLegend')}</legend>
                        <div className={styles.bflp_fieldRow}>
                            <div className={styles.bflp_fieldGroup}>
                                {/* F-04/F-05: required + aria-required + aria-invalid + aria-describedby */}
                                <label className={styles.bflp_label} htmlFor="bflp-jail-name">
                                    {t('jails.name')}
                                    <span aria-hidden="true" className={styles.bflp_required}>*</span>
                                </label>
                                <input
                                    required
                                    aria-describedby={nameError ? 'bflp-jail-name-hint bflp-jail-name-error' : 'bflp-jail-name-hint'}
                                    aria-invalid={nameError ? 'true' : undefined}
                                    aria-required="true"
                                    className={styles.bflp_input}
                                    disabled={!editingForm.isNew}
                                    id="bflp-jail-name"
                                    type="text"
                                    value={editingForm.name}
                                    onChange={e => {
                                        setNameError('');
                                        setEditingForm(prev => ({...prev, name: e.target.value}));
                                    }}
                                />
                                <p className={styles.bflp_hint} id="bflp-jail-name-hint">{t('jails.nameHint')}</p>
                                {/* F-05: always-present error node */}
                                <p
                                    aria-atomic="true"
                                    aria-live="polite"
                                    className={styles.bflp_fieldError}
                                    id="bflp-jail-name-error"
                                >
                                    {nameError || ''}
                                </p>
                            </div>
                            <div className={styles.bflp_fieldGroup}>
                                <span className={styles.bflp_label} id="bflp-jail-enabled-label">{t('jails.enabled')}</span>
                                <label className={styles.bflp_toggle}>
                                    <input
                                        aria-labelledby="bflp-jail-enabled-label"
                                        checked={editingForm.enabled}
                                        type="checkbox"
                                        onChange={e => setEditingForm(prev => ({...prev, enabled: e.target.checked}))}
                                    />
                                    <span className={styles.bflp_toggleSlider}/>
                                </label>
                            </div>
                        </div>
                    </fieldset>

                    <fieldset className={styles.bflp_fieldset}>
                        <legend className={styles.bflp_fieldsetLegend}>{t('jails.thresholdsLegend')}</legend>
                        <div className={styles.bflp_fieldRow}>
                            <div className={styles.bflp_fieldGroup}>
                                <label className={styles.bflp_label} htmlFor="bflp-jail-maxretry">{t('jails.maxRetry')}</label>
                                {/* F-09: unit/meaning hint */}
                                <p className={styles.bflp_hint} id="bflp-jail-maxretry-hint">{t('jails.maxRetryHint')}</p>
                                <input
                                    aria-describedby={fieldErrors.maxRetry ? 'bflp-jail-maxretry-hint bflp-jail-maxretry-error' : 'bflp-jail-maxretry-hint'}
                                    aria-invalid={fieldErrors.maxRetry ? 'true' : undefined}
                                    className={styles.bflp_input}
                                    id="bflp-jail-maxretry"
                                    min="1"
                                    type="number"
                                    value={editingForm.maxRetry}
                                    onChange={e => {
                                        setFieldErrors(prev => ({...prev, maxRetry: undefined}));
                                        setEditingForm(prev => ({...prev, maxRetry: e.target.value}));
                                    }}
                                />
                                <p
                                    aria-atomic="true"
                                    aria-live="polite"
                                    className={styles.bflp_fieldError}
                                    id="bflp-jail-maxretry-error"
                                >
                                    {fieldErrors.maxRetry || ''}
                                </p>
                            </div>
                            <div className={styles.bflp_fieldGroup}>
                                <label className={styles.bflp_label} htmlFor="bflp-jail-findtime">{t('jails.findTimeSeconds')}</label>
                                {/* F-09: unit/meaning hint */}
                                <p className={styles.bflp_hint} id="bflp-jail-findtime-hint">{t('jails.findTimeSecondsHint')}</p>
                                <input
                                    aria-describedby={fieldErrors.findTimeSeconds ? 'bflp-jail-findtime-hint bflp-jail-findtime-error' : 'bflp-jail-findtime-hint'}
                                    aria-invalid={fieldErrors.findTimeSeconds ? 'true' : undefined}
                                    className={styles.bflp_input}
                                    id="bflp-jail-findtime"
                                    min="1"
                                    type="number"
                                    value={editingForm.findTimeSeconds}
                                    onChange={e => {
                                        setFieldErrors(prev => ({...prev, findTimeSeconds: undefined}));
                                        setEditingForm(prev => ({...prev, findTimeSeconds: e.target.value}));
                                    }}
                                />
                                <p
                                    aria-atomic="true"
                                    aria-live="polite"
                                    className={styles.bflp_fieldError}
                                    id="bflp-jail-findtime-error"
                                >
                                    {fieldErrors.findTimeSeconds || ''}
                                </p>
                            </div>
                            <div className={styles.bflp_fieldGroup}>
                                <label className={styles.bflp_label} htmlFor="bflp-jail-bantime">{t('jails.banTimeSeconds')}</label>
                                {/* F-09: unit/meaning hint */}
                                <p className={styles.bflp_hint} id="bflp-jail-bantime-hint">{t('jails.banTimeSecondsHint')}</p>
                                <input
                                    aria-describedby={fieldErrors.banTimeSeconds ? 'bflp-jail-bantime-hint bflp-jail-bantime-error' : 'bflp-jail-bantime-hint'}
                                    aria-invalid={fieldErrors.banTimeSeconds ? 'true' : undefined}
                                    className={styles.bflp_input}
                                    id="bflp-jail-bantime"
                                    min="1"
                                    type="number"
                                    value={editingForm.banTimeSeconds}
                                    onChange={e => {
                                        setFieldErrors(prev => ({...prev, banTimeSeconds: undefined}));
                                        setEditingForm(prev => ({...prev, banTimeSeconds: e.target.value}));
                                    }}
                                />
                                <p
                                    aria-atomic="true"
                                    aria-live="polite"
                                    className={styles.bflp_fieldError}
                                    id="bflp-jail-bantime-error"
                                >
                                    {fieldErrors.banTimeSeconds || ''}
                                </p>
                            </div>
                        </div>
                    </fieldset>

                    <div className={styles.bflp_inlineActions}>
                        <Button
                            isDisabled={saving || !editingForm.name.trim()}
                            label={saving ? t('label.saving') : t('label.save')}
                            type="submit"
                            size="big"
                        />
                        <Button
                            isDisabled={saving}
                            label={t('label.cancel')}
                            size="big"
                            onClick={() => {
                                setNameError('');
                                setFieldErrors({});
                                setEditingForm(null);
                            }}
                        />
                    </div>
                </form>
            )}

            {jails.length === 0 ? (
                <Typography className={styles.bflp_emptyState}>{t('jails.noJails')}</Typography>
            ) : (
                <table className={styles.bflp_table}>
                    {/* F-11: table caption */}
                    <caption className={styles.bflp_tableCaption}>{t('jails.tableCaption')}</caption>
                    <thead>
                        <tr>
                            {/* F-12: aria-sort on the pre-sorted Name column */}
                            <th aria-sort="ascending" scope="col">{t('jails.colName')}</th>
                            <th scope="col">{t('jails.colEnabled')}</th>
                            <th scope="col">{t('jails.colMaxRetry')}</th>
                            <th scope="col">{t('jails.colFindTime')}</th>
                            <th scope="col">{t('jails.colBanTime')}</th>
                            <th scope="col">{t('jails.colActions')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        {jails.map(j => (
                            <tr key={j.name}>
                                <td className={styles.bflp_ipCell}>{j.name}</td>
                                <td>
                                    {/* F-13: i18n for on/off */}
                                    <span className={`${styles.bflp_badge} ${j.enabled ? styles['bflp_badge--enabled'] : styles['bflp_badge--disabled']}`}>
                                        {j.enabled ? t('label.on') : t('label.off')}
                                    </span>
                                </td>
                                <td>{j.maxRetry}</td>
                                {/* F-10: human-readable durations */}
                                <td>{formatDuration(j.findTimeSeconds)}</td>
                                <td>{formatDuration(j.banTimeSeconds)}</td>
                                {/* F-21/F-28: table action buttons >=44x44 via bflp_target */}
                                <td>
                                    <Button
                                        className={styles.bflp_target}
                                        type="button"
                                        size="big"
                                        variant="outlined"
                                        label={t('label.edit')}
                                        onClick={() => setEditingForm({
                                            banTimeSeconds: j.banTimeSeconds,
                                            enabled: j.enabled,
                                            findTimeSeconds: j.findTimeSeconds,
                                            isNew: false,
                                            maxRetry: j.maxRetry,
                                            name: j.name
                                        })}
                                    />
                                    <Button
                                        className={`${styles.bflp_target} ${styles.bflp_danger}`}
                                        isDisabled={deleting}
                                        type="button"
                                        size="big"
                                        variant="outlined"
                                        color="danger"
                                        label={t('label.delete')}
                                        onClick={() => handleDeleteRequest(j.name)}
                                    />
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            )}

            {/* F-19/F-30: accessible confirm dialog for delete */}
            <ConfirmDialog
                isOpen={Boolean(confirmDelete)}
                message={t('jails.confirmDelete', {name: confirmDelete})}
                onCancel={handleDeleteCancel}
                onConfirm={handleDeleteConfirm}
            />
        </Paper>
    );
};

export default JailsTab;
