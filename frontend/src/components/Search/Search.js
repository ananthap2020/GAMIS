import React, { useEffect } from 'react';
import classes from './search.module.css';
import {useNavigate} from 'react-router-dom';
import {useState} from 'react';
import {useParams} from 'react-router-dom';
export default function Search() {
    const [term,setTerm]=useState('');
    const navigate=useNavigate();
    const {searchTerm}=useParams();
    useEffect(()=> {
setTerm(searchTerm ?? '') ;
    },[searchTerm]);
    const search = async()=>{
        term? navigate('/search/'+term):navigate('/');
    };
    return ( <div className={classes.container}>
        <input type='text' 
        placeholder='Search'
        onChange={e=>setTerm(e.target.value)}
        onKeyUp={e=>e.key==='Enter' && search()}
        value={term}
        />
        <button onClick={search}>Search</button>
    </div>
    )
}