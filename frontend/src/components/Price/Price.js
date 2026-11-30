import React from 'react';

export default function Price({ price, locale = 'en-IN', currency = 'INR' }) {
    const formatPrice = () =>
        new Intl.NumberFormat(locale, {
            style: 'currency',
            currency: String(currency), // Ensure currency is a string
        }).format(price);

    return <span>{formatPrice()}</span>;
}